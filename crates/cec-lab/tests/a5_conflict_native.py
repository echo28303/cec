#!/usr/bin/env python3
"""Fixed W09 successor case and driver, composing existing native lifecycle.

The common namespace coordinator owns native daemons, replay, resource sampling,
and cleanup. This module owns a finite driver with exact synthetic W09 groups.
All successful responses remain provisional until strict signed replay/export.
"""
from __future__ import annotations
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import time

SCHEMA='cec-ironwood-w09-successor-namespace-benchmark-v1'
PLAN='cec-a5-w09-driver-plan-v1'
TRACE='cec-a5-w09-driver-trace-v1'
SOURCE='crates/cec-lab/tests/a5_conflict_native.py'
ROLES={'fixture','delivery','warmup_driver','driver_source'}
READINESS='READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION'
MEASURED='A5_MEASURED_POPULATION'
PURPOSE_SCHEMA={READINESS:'cec-a5-w09-readiness-workload-v1', MEASURED:'cec-a5-w09-measured-workload-v1'}
def workload_purpose(value):
    purpose=value.get('purpose') if type(value)is dict else None
    need(purpose in PURPOSE_SCHEMA and value.get('schema')==PURPOSE_SCHEMA[purpose],'W09_WORKLOAD_SCHEMA')
    return purpose

GROUPS=('g01','g02')
STOP_REQUESTED=False

class Failure(ValueError):pass

def need(ok,code):
    if not ok:raise Failure(code)

def encoded(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def stable_bytes(path,maximum,private):
    path=Path(path)
    need(path.is_absolute() and path.resolve(strict=True)==path,'W09_CANONICAL_INPUT')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    def identity(info):
        return (info.st_dev,info.st_ino,info.st_uid,info.st_mode,info.st_nlink,
                info.st_mtime_ns,info.st_ctime_ns,info.st_size)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==os.getuid()
            and before.st_mode&(0o077 if private else 0o022)==0 and before.st_size<=maximum,'W09_PRIVATE_INPUT')
        raw=stream.read(maximum+1)
        need(len(raw)==before.st_size and identity(before)==identity(os.fstat(stream.fileno()))
            ==identity(path.lstat()),'W09_INPUT_CHANGED')
        return raw

def sha(path):return hashlib.sha256(stable_bytes(path,1024**3,False)).hexdigest()
def read(path,maximum=65536):return stable_bytes(path,maximum,True)

def document(path,maximum=65536):return json.loads(read(path,maximum))

def new(path,value):
    raw=encoded(value);fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,'wb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
    return hashlib.sha256(raw).hexdigest()

def atomic(path,value):
    temporary=path.with_name(path.name+'.next')
    new(temporary,value);os.replace(temporary,path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)

def validate_workload(value):
    workload_purpose(value)
    expected=[{'index':0,'sample':'warmup','sender':'s00','recipient':'r00','amount':40,'conflict_group':None,'branch':None}]+[
        {'index':1+2*i+j,'sample':'measured','sender':group,'recipient':group+branch,'amount':amount,
         'conflict_group':group,'branch':branch} for i,group in enumerate(GROUPS)
         for j,(branch,amount) in enumerate((('a',40),('b',50)))]
    need(value.get('actions')==expected and value.get('schedule')=={
        'group_arrival_interval_ms':30000,'within_group_release_skew_ms':0,
        'action_cutoff_seconds':120,'drain_seconds':120}
        and value.get('delivery')=={'cec':{'a':['v000','v001'],'b':['v002','v003']},
            'bft-control':'same scheduled tick, distinct ordinary ingress'}
        and value.get('groups_have_disjoint_real_inputs')is True,'W09_FIXED_GROUPS_AND_BOUNDARIES')
    return {'schema':PLAN,'groups':2,'measured_actions':4,'group_arrival_interval_ms':30000,
            'drain_seconds':120,'action_cutoff_seconds':120}


ARTIFACT_HELPER_SHA256 = "b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e"
CANONICAL_ARTIFACT_STORE = Path("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store")

def shared_image(path, expected, size):
    """Authenticate a shared executable; metadata readers remain single-link."""
    import types
    root = Path(__file__).resolve().parents[3]
    source_path = root / "scripts/cec_artifacts.py"
    need(source_path.resolve(strict=True) == source_path, "SHARED_HELPER_PATH")
    def version(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    fd = os.open(source_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and before.st_nlink == 1 and not before.st_mode & 0o022
             and 0 < before.st_size <= 1024**2, "SHARED_HELPER_METADATA")
        raw = stream.read(1024**2 + 1)
        need(len(raw) == before.st_size and version(before) == version(os.fstat(stream.fileno()))
             == version(source_path.lstat()) and hashlib.sha256(raw).hexdigest() == ARTIFACT_HELPER_SHA256,
             "SHARED_HELPER_SOURCE_CHANGED")
    module = types.ModuleType("cec_scoped_image_artifacts")
    module.__file__ = str(source_path)
    exec(compile(raw, str(source_path), "exec"), module.__dict__)
    store = module.Store(root=os.environ.get("CEC_ARTIFACT_STORE", str(CANONICAL_ARTIFACT_STORE)), create=False)
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "SHARED_IMAGE_PATH")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and stat.S_IMODE(before.st_mode) == 0o500 and before.st_size == size,
             "SHARED_IMAGE_METADATA")
        obj = store.verify(expected, size=size)
        need(os.path.samestat(before, obj.lstat()), "SHARED_IMAGE_CANONICAL_BINDING")
        digestor = hashlib.sha256()
        remaining = size
        while remaining:
            chunk = os.read(fd, min(1024**2, remaining))
            need(bool(chunk), "SHARED_IMAGE_TRUNCATED")
            digestor.update(chunk); remaining -= len(chunk)
        need(digestor.hexdigest() == expected and version(before) == version(os.fstat(fd))
             == version(path.lstat()) == version(obj.lstat())
             and path.resolve(strict=True) == path, "SHARED_IMAGE_CHANGED")
    finally:
        os.close(fd)

def image(record,root,source_map,source):
    need(type(record)is dict and set(record)=={'path','sha256','bytes','source'}
        and record['source']==source and re.fullmatch('[0-9a-f]{64}',record['sha256'])
        and type(record['bytes'])is int and 1<=record['bytes']<=1024**3,'W09_ROLE_FIELDS')
    path=Path(record['path'])
    need(path.is_absolute() and path.resolve(strict=True)==path and path.is_relative_to(root/'.local')
        and path.is_file() and path.stat().st_uid==os.getuid()
        and path.stat().st_mode&0o022==0 and path.stat().st_size==record['bytes']
        and source in source_map,'W09_QUALIFIED_ROLE_CHANGED')
    if path.stat().st_nlink==1:
        need(sha(path)==record['sha256'],'W09_QUALIFIED_ROLE_CHANGED')
    else:
        need(source != SOURCE,'W09_DRIVER_SOURCE_SINGLE_LINK')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:need(os.read(fd,4)==b'\x7fELF','W09_NATIVE_ELF_REQUIRED')
        finally:os.close(fd)
        shared_image(path,record['sha256'],record['bytes'])
    return path

def authority_record(reference,B):
    need(type(reference)is dict and set(reference)=={'path','sha256'}
        and re.fullmatch('[0-9a-f]{64}',reference['sha256']),'W09_EVIDENCE_REFERENCE')
    path=B.canonical(Path(reference['path']),B.SUPPORT/'evidence')
    need(B.sha(path)==reference['sha256'],'W09_EVIDENCE_CHANGED')
    return B.read_json(path)


def reviewed_roles(value,B):
    measured=value.get('schema')=='cec-a5-w09-measured-authority-v1'
    scope=MEASURED if measured else READINESS
    qualification_schema='cec-a5-w09-measured-component-qualification-v1' if measured else 'cec-a5-w09-component-qualification-v1'
    review_schema='cec-a5-w09-measured-independent-review-v1' if measured else 'cec-a5-w09-independent-review-v1'
    bindings={key:value[key] for key in ('source_commit','source_sha256','build_freeze','driver_freeze','network_freeze')}
    bindings['role_sha256']={key:role['sha256'] for key,role in value['roles'].items()}
    qualification=authority_record(value['qualification'],B)
    need(type(qualification)is dict and set(qualification)==set(bindings)|{'schema','state','scope','commands'}
        and qualification['schema']==qualification_schema
        and qualification['state']=='PASS' and qualification['scope']==scope
        and all(qualification[key]==expected for key,expected in bindings.items()),'W09_QUALIFICATION_BINDINGS')
    B.pinned_evidence(qualification['commands'])
    review=authority_record(value['independent_review'],B)
    need(type(review)is dict and set(review)==set(bindings)|{'schema','state','scope','qualification','findings','review_evidence'}
        and review['schema']==review_schema and review['state']=='ACCEPT'
        and review['scope']==scope
        and review['qualification']==value['qualification'] and review['findings']==[]
        and all(review[key]==expected for key,expected in bindings.items()),'W09_INDEPENDENT_REVIEW_BINDINGS')
    reference=review['review_evidence']
    need(type(reference)is dict and set(reference)=={'path','sha256'},'W09_REVIEW_EVIDENCE')
    path=B.canonical(Path(reference['path']),B.SUPPORT/'evidence')
    need(B.sha(path)==reference['sha256'] and 1<=path.stat().st_size<=1024*1024,'W09_REVIEW_EVIDENCE_CHANGED')


def owner_measured_roles(value,B,*,binding_reference):
    need(value['operational_measurement_binding']==binding_reference,'W09_OWNER_BINDING_REFERENCE')
    # Authenticate the shared owner binding validator before executing its source.
    relative='scripts/cec-namespace-benchmark-prepare.py'
    path=B.ROOT/relative
    raw=stable_bytes(path,512*1024,False)
    need(hashlib.sha256(raw).hexdigest()==value['source_sha256'].get(relative),
        'W09_OWNER_PREPARER_SOURCE')
    spec=importlib.util.spec_from_file_location('cec_w09_owner_preparer',path)
    preparer=importlib.util.module_from_spec(spec)
    exec(compile(raw,str(path),'exec'),preparer.__dict__)
    try:
        binding=preparer.owner_measurement_binding(binding_reference,
            value['source_sha256'],value['source_commit'])
    except preparer.Refused as error:
        code=str(error)
        raise Failure(code if re.fullmatch('[A-Z][A-Z0-9_]{1,79}',code)
            else 'W09_OWNER_MEASUREMENT_REFUSED') from error
    reference=binding['original_typed_authorities']['w09']
    need(reference['sha256']=='44062bf94f8a1c3a1c4303d674da84435af46220f73df4a5637a400ddda25da6',
        'W09_ORIGINAL_TYPED_AUTHORITY')
    original=authority_record(reference,B)
    fields={'schema','state','source_commit','source_sha256','build_freeze','driver_freeze','network_freeze',
        'roles','qualification','independent_review'}
    need(type(original)is dict and set(original)==fields
        and original['schema']=='cec-a5-w09-measured-authority-v1'
        and original['state']=='REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN'
        and original['source_sha256']==binding['historical_source_sha256']
        and value['qualification']==original['qualification']
        and value['independent_review']==original['independent_review'],
        'W09_HISTORICAL_AUTHORITY_JOIN')
    old_build=authority_record(original['build_freeze'],B)
    old_driver,_,_=B.resolve_driver_freeze(Path(original['driver_freeze']['path']),
        original['driver_freeze']['sha256'])
    old_network=authority_record(original['network_freeze'],B)
    need(old_build.get('source_commit')==old_driver.get('git_head')==original['source_commit']
        and old_build.get('source_files')==old_network.get('source_sha256')==original['source_sha256'],
        'W09_HISTORICAL_SOURCE_FREEZE_JOIN')
    reviewed_roles(original,B)
    need(set(value['roles'])==set(original['roles'])==ROLES and
        all(value['roles'][role]==original['roles'][role] for role in ROLES-{'driver_source'}),
        'W09_UNCHANGED_COMPILED_ROLES')
    sources={'fixture':'crates/cec-lab/examples/a5_conflict_fixture.rs',
        'delivery':'crates/cec-network/examples/a5_conflict_delivery.rs',
        'warmup_driver':'crates/cec-wallet/examples/end_to_end.rs','driver_source':SOURCE}
    old_paths={role:image(original['roles'][role],B.ROOT,original['source_sha256'],source)
        for role,source in sources.items()}
    need(sha(old_paths['driver_source'])==original['source_sha256'][SOURCE],
        'W09_HISTORICAL_DRIVER_SOURCE_COPY')


def owner_measured_authority(value,plan,freezes,B,*,binding_reference):
    fields={'schema','state','source_commit','source_sha256','build_freeze','driver_freeze','network_freeze',
        'roles','qualification','independent_review','operational_measurement_binding'}
    need(type(value)is dict and set(value)==fields
        and value['schema']=='cec-a5-w09-owner-measured-authority-v1'
        and value['state']=='REVIEWED_OPERATIONAL_MEASUREMENT_ONLY','W09_OWNER_AUTHORITY_SCHEMA')
    need(value['build_freeze']==plan['input']['build_freeze']
        and value['source_sha256']==freezes['source_sha256']
        and re.fullmatch('[0-9a-f]{40}',value['source_commit'])
        and value['driver_freeze']['sha256']==freezes['driver_freeze_sha256']
        and value['network_freeze']['sha256']==freezes['network_freeze_sha256'],'W09_FULL_SOURCE_BINDING')
    build=authority_record(value['build_freeze'],B)
    driver,_,_=B.resolve_driver_freeze(Path(value['driver_freeze']['path']),value['driver_freeze']['sha256'])
    need(build.get('source_commit')==driver.get('git_head')==value['source_commit']
        and build.get('source_files')==value['source_sha256'],'W09_SOURCE_COMMIT_AND_BUILD_JOIN')
    owner_measured_roles(value,B,binding_reference=binding_reference)
    need(set(value['roles'])==ROLES,'W09_EXACT_TEST_ONLY_ROLES')
    sources={'fixture':'crates/cec-lab/examples/a5_conflict_fixture.rs',
        'delivery':'crates/cec-network/examples/a5_conflict_delivery.rs',
        'warmup_driver':'crates/cec-wallet/examples/end_to_end.rs','driver_source':SOURCE}
    paths={role:image(value['roles'][role],B.ROOT,value['source_sha256'],source) for role,source in sources.items()}
    need(sha(paths['driver_source'])==value['source_sha256'][SOURCE],'W09_DRIVER_SOURCE_COPY')
    return paths


def authority(value,plan,freezes,B,expected_purpose=READINESS):
    need(expected_purpose in PURPOSE_SCHEMA,'W09_AUTHORITY_PURPOSE')
    expected_schema='cec-a5-w09-measured-authority-v1' if expected_purpose==MEASURED else 'cec-a5-w09-readiness-authority-v1'
    fields={'schema','state','source_commit','source_sha256','build_freeze','driver_freeze','network_freeze',
        'roles','qualification','independent_review'}
    need(type(value)is dict and set(value)==fields and value['schema']==expected_schema
        and value['state']=='REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN','W09_AUTHORITY_SCHEMA')
    need(value['build_freeze']==plan['input']['build_freeze']
        and value['source_sha256']==freezes['source_sha256']
        and re.fullmatch('[0-9a-f]{40}',value['source_commit'])
        and value['driver_freeze']['sha256']==freezes['driver_freeze_sha256']
        and value['network_freeze']['sha256']==freezes['network_freeze_sha256'],'W09_FULL_SOURCE_BINDING')
    build=authority_record(value['build_freeze'],B)
    driver,_,_=B.resolve_driver_freeze(Path(value['driver_freeze']['path']),value['driver_freeze']['sha256'])
    need(build.get('source_commit')==driver.get('git_head')==value['source_commit']
        and build.get('source_files')==value['source_sha256'],'W09_SOURCE_COMMIT_AND_BUILD_JOIN')
    reviewed_roles(value,B)
    need(set(value['roles'])==ROLES,'W09_EXACT_TEST_ONLY_ROLES')
    sources={'fixture':'crates/cec-lab/examples/a5_conflict_fixture.rs',
        'delivery':'crates/cec-network/examples/a5_conflict_delivery.rs',
        'warmup_driver':'crates/cec-wallet/examples/end_to_end.rs','driver_source':SOURCE}
    paths={role:image(value['roles'][role],B.ROOT,value['source_sha256'],source) for role,source in sources.items()}
    need(sha(paths['driver_source'])==value['source_sha256'][SOURCE],'W09_DRIVER_SOURCE_COPY')
    return paths

def prepare(S,B,lab,run,held,directory,value,workload,freezes,authority_value,*,operational_binding_reference=None):
    validate_workload(workload)
    purpose=workload_purpose(workload)
    if authority_value.get('schema')=='cec-a5-w09-owner-measured-authority-v1':
        need(purpose==MEASURED and operational_binding_reference is not None,'W09_OWNER_MEASURED_PURPOSE')
        paths=owner_measured_authority(authority_value,S.PLAN,freezes,B,
            binding_reference=operational_binding_reference)
    else:
        need(operational_binding_reference is None,'W09_FORMAL_BINDING_REFERENCE')
        paths=authority(authority_value,S.PLAN,freezes,B,purpose)
    need(authority_value['source_commit']==run.manifest['code_commit'],'W09_RUN_SOURCE_COMMIT_JOIN')
    private=directory/'private';lab.new_directory(private)
    output=run.path/('evidence/a5-w09-measured' if purpose==MEASURED else 'evidence/a5-w09-readiness');lab.new_directory(output)
    # The warmup uses the unchanged instrumented, signed-history wallet driver.
    recipient=run.path/'wallet-configs/r00.json'
    raw,_=S.command('w09-warmup-address',[run.binary('wallet'),'address','--config',str(recipient)],
        S.PLAN['input']['binary_sha256']['wallet'],S.remaining(120),65536,workers=2)
    address=S.parsed(raw,65536).get('address');need(type(address)is str,'W09_WARMUP_ADDRESS')
    request=private/'warmup-request.json';lab.write_new(request,lab.encoded({'address':address,'amount':40}))
    warmup=private/'warmup-plan.json'
    lab.write_new(warmup,lab.encoded({'schema':'cec-wallet-end-to-end-plan-v1',
        'run_directory':str(run.path),'run_id':run.manifest['run_id'],'run_manifest_sha256':run.manifest_hash,
        'output_directory':str(output/'warmup'),'poll_interval_ms':1000,'max_polls_per_action':120,
        'artifact_timeout_ms':2000,'max_exact_retries':2,'actions':[{'sample':'warmup',
        'sender_config':str(run.path/'wallet-configs/s00.json'),'recipient_config':str(recipient),
        'request_file':str(request),'deadline_seconds':120,'depends_on':None}]}))
    job={'schema':'cec-a5-w09-fixture-job-v1','run':str(run.path),'run_id':run.manifest['run_id'],
        'manifest_sha256':run.manifest_hash,'output_directory':str(run.path/'evidence/a5-w09-fixture'),
        'phase':'before-native','borrowed_lease':{'owner_pid':os.getpid(),'descriptor':held.fd},'warmup_trace':None}
    if value['kind']=='consensus_only':
        fixture_job=private/'fixture-job.json';lab.write_new(fixture_job,lab.encoded(job))
        S.command('w09-genuine-pregeneration',[str(paths['fixture']),'--job',str(fixture_job),
            '--job-sha256',B.sha(fixture_job)],authority_value['roles']['fixture']['sha256'],S.remaining(180),65536,workers=2)
    plan={'schema':PLAN,'purpose':purpose,
        'repository':str(B.ROOT),'run_directory':str(run.path),'run_id':run.manifest['run_id'],'manifest_sha256':run.manifest_hash,
        'mode':run.manifest['mode'],'kind':value['kind'],'output_directory':str(output),
        'roles':authority_value['roles'],'source_sha256':authority_value['source_sha256'],
        'warmup_plan_file':str(warmup),'warmup_plan_sha256':B.sha(warmup),
        'fixture_job':job,'group_arrival_interval_ms':30000,'drain_seconds':120,'action_cutoff_seconds':120,
        'whole_deadline_ns':S.PLAN['work_deadline_ns']-200*10**9}
    path=private/'w09-plan.json';lab.write_new(path,lab.encoded(plan))
    return path,{'wrapper_sha256':B.sha(path),'reference_sha256':B.sha(warmup)},paths

def cli_io(pid):
    try:return {k:int(v) for k,v in (line.split(':',1) for line in Path(f'/proc/{pid}/io').read_text().splitlines())}
    except (OSError,ValueError):return None

def command(plan,argv,label,timeout,*,extra=False):
    global STOP_REQUESTED
    need(not STOP_REQUESTED and time.monotonic_ns()<plan['whole_deadline_ns'],'W09_WHOLE_DEADLINE')
    path=Path(plan['output_directory'])/label
    stdout=path.with_suffix('.stdout');stderr=path.with_suffix('.stderr')
    began=time.monotonic_ns();deadline=min(plan['whole_deadline_ns'],began+int(timeout*10**9))
    with stdout.open('xb') as out,stderr.open('xb') as err:
        child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,
            cwd=plan['run_directory'],env={'PATH':os.defpath,'LANG':'C.UTF-8','RAYON_NUM_THREADS':'2',
                'GOMAXPROCS':'1','CEC_LAB_REPOSITORY':plan['repository']})
        terminal=None;timed_out=False
        while terminal is None:
            if STOP_REQUESTED or time.monotonic_ns()>=deadline:
                timed_out=True;child.terminate()
            terminal=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
            if terminal is None:
                if timed_out and time.monotonic_ns()>=deadline+5*10**9:child.kill()
                time.sleep(.02)
        io=cli_io(child.pid)
        _,status,usage=os.wait4(child.pid,0);child.returncode=os.waitstatus_to_exitcode(status)
    finished=time.monotonic_ns()
    row={'schema':'cec-a5-w09-command-v1','label':label,'pid':child.pid,'started_ns':began,
        'finished_ns':finished,'exit_code':child.returncode,'timed_out':timed_out,'wait4_reaped':True,
        'io_at_exit':io,'io_at_exit_unavailable_reason':None if io is not None else 'OS_COUNTER_UNAVAILABLE',
        'rusage':{'user_seconds':usage.ru_utime,'system_seconds':usage.ru_stime,'max_rss_kib':usage.ru_maxrss,
            'input_512b_units':usage.ru_inblock,'output_512b_units':usage.ru_oublock},
        'stdout_sha256':sha(stdout),'stderr_sha256':sha(stderr)}
    new(path.with_suffix('.json'),row)
    need(stdout.stat().st_size<=16*1024**2 and stderr.stat().st_size<=1024**2,'W09_COMMAND_LOG_BOUND')
    need(not timed_out and child.returncode==0,'W09_COMMAND_FAILED')
    return row

def request(address,body):
    need(type(address)is str and re.fullmatch(r'127\.0\.0\.1:[1-9][0-9]{0,4}',address),'W09_LOOPBACK_API')
    raw=encoded(body);conn=http.client.HTTPConnection('127.0.0.1',int(address.split(':')[1]),timeout=2)
    began=time.monotonic_ns()
    try:
        conn.request('POST','/v0',body=raw,headers={'Content-Type':'application/json','Connection':'close'})
        reply=conn.getresponse();data=reply.read(65537)
        need(len(data)<=65536,'W09_API_RESPONSE_BOUND');parsed=json.loads(data)
        return {'started_ns':began,'finished_ns':time.monotonic_ns(),'http_status':reply.status,
            'response':parsed,'transport_error':None}
    except (OSError,ValueError,http.client.HTTPException):
        return {'started_ns':began,'finished_ns':time.monotonic_ns(),'http_status':None,'response':None,
            'transport_error':'BOUNDED_REQUEST_UNAVAILABLE'}
    finally:conn.close()

LIVE_TIMES=('checkpoint_verified_ns','recipient_verification_started_ns',
    'recipient_verification_complete_ns','recipient_respend_ready_ns')
def validate_live(value,action,plan,command_row):
    keys={'schema','state','run_id','manifest_sha256','tx_id_hex','time_namespace_inode','clock',
        'started_ns','finished_ns','verified_height','exact_committed_payment','recipient_declared_value_verified',
        'recipient_witness_spendable','history_bytes'}|set(LIVE_TIMES)
    need(type(value)is dict and set(value)==keys and value['schema']=='cec-a5-w09-live-observation-v1'
        and value['state']=='PASS' and value['clock']=='CLOCK_MONOTONIC'
        and value['time_namespace_inode']==os.stat('/proc/self/ns/time').st_ino
        and value['run_id']==plan['run_id'] and value['manifest_sha256']==plan['manifest_sha256']
        and value['tx_id_hex']==action['tx_id_hex']
        and all(value[k]is True for k in ('exact_committed_payment','recipient_declared_value_verified','recipient_witness_spendable')),
        'W09_LIVE_INDEPENDENT_CONTEXT')
    stamps=[command_row['started_ns'],value['started_ns']]+[value[k] for k in LIVE_TIMES]+[
        value['finished_ns'],command_row['finished_ns']]
    need(all(type(v)is int and v>=0 for v in stamps) and stamps==sorted(stamps)
        and type(value['verified_height'])is int and 1<=value['verified_height']<=512
        and type(value['history_bytes'])is int and 0<value['history_bytes']<=64*1024**2,
        'W09_LIVE_SHARED_CLOCK_BRACKETS')
    return {key:value[key] for key in LIVE_TIMES}

def driver(plan_path):
    os.umask(0o077)
    plan=document(plan_path)
    need(plan.get('schema')==PLAN and plan.get('purpose')in PURPOSE_SCHEMA
        and plan.get('kind')in ('real_wallet','consensus_only') and plan.get('mode')in ('cec','bft-control')
        and plan.get('group_arrival_interval_ms')==30000 and plan.get('drain_seconds')==120
        and plan.get('action_cutoff_seconds')==120,'W09_DRIVER_PLAN')
    run=Path(plan['run_directory']);output=Path(plan['output_directory'])
    need(output==run/'evidence/a5-w09-readiness' and sha(run/'manifest.json')==plan['manifest_sha256'],
        'W09_DRIVER_RUN_BINDING')
    roles=plan['roles'];need(set(roles)==ROLES,'W09_DRIVER_ROLES')
    sources={'fixture':'crates/cec-lab/examples/a5_conflict_fixture.rs','delivery':'crates/cec-network/examples/a5_conflict_delivery.rs',
        'warmup_driver':'crates/cec-wallet/examples/end_to_end.rs','driver_source':SOURCE}
    paths={role:image(roles[role],Path(plan['repository']),plan['source_sha256'],source) for role,source in sources.items()}
    need(sha(plan['warmup_plan_file'])==plan['warmup_plan_sha256'],'W09_WARMUP_PLAN_PIN')
    trace={'schema':TRACE,'state':'RUNNING','run_id':plan['run_id'],'manifest_sha256':plan['manifest_sha256'],
        'mode':plan['mode'],'kind':plan['kind'],'purpose':plan['purpose'],'plan_sha256':sha(plan_path),
        'clock':'CLOCK_MONOTONIC on one host/time namespace; helper durations retain independent clock scope',
        'driver_started_ns':time.monotonic_ns(),'commands':[],'actions':[],'polls':[]}
    trace_path=output/'trace.json';new(trace_path,trace)
    try:
        trace['commands'].append(command(plan,[str(paths['warmup_driver']),'--plan',plan['warmup_plan_file']],
            'warmup-command',180))
        warmup_path=output/'warmup/trace.json';warmup=document(warmup_path,1024*1024)
        need(warmup.get('state')=='PASS' and warmup.get('run_id')==plan['run_id'],'W09_GENUINE_WARMUP')
        generated=document(run/'generated-public.json',1024*1024)
        validators=generated['validators'];need(len(validators)==4,'W09_FOUR_VALIDATORS')
        # The normal warmup has already verified recipient readiness. Require
        # all four actual public committed heads to converge before arrivals.
        for attempt in range(30):
            health=[request(v['api_listen_address'],{'operation':'get_health'}) for v in validators]
            good=[r['response']['data'] for r in health if isinstance(r['response'],dict) and r['response'].get('ok')is True and r['response'].get('data',{}).get('ready')is True]
            if len(good)==4 and len({(h['height'],h['state_hash_hex']) for h in good})==1:break
            time.sleep(1)
        else:raise Failure('W09_WARMUP_HEAD_CONVERGENCE')
        trace['warmup_trace_sha256']=sha(warmup_path);trace['warmup_heads']=health
        arm=time.monotonic_ns();trace['measured_start_ns']=arm
        if plan['kind']=='real_wallet':
            job={**plan['fixture_job'],'phase':'after-warmup','warmup_trace':{'path':str(warmup_path),'sha256':sha(warmup_path)}}
            path=output/'live-fixture-job.json';pin=new(path,job)
            trace['commands'].append(command(plan,[str(paths['fixture']),'--job',str(path),'--job-sha256',pin],
                'live-genuine-preparation',180))
        fixture=document(run/'evidence/a5-w09-fixture/RESULT.json')
        need(fixture['run_id']==plan['run_id'] and fixture['manifest_sha256']==plan['manifest_sha256'],
            'W09_GENUINE_FIXTURE_IDENTITY')
        contexts={key:generated[key] for key in ('network_id_hex','config_hash_hex','profile_id_hex')}
        need(len(fixture['groups'])==2,'W09_EXACT_GROUP_COUNT')
        for group_index,group in enumerate(fixture['groups']):
            scheduled=arm+group_index*30*10**9
            while time.monotonic_ns()<scheduled and not STOP_REQUESTED:time.sleep(.02)
            need(not STOP_REQUESTED,'W09_EXTERNAL_TERMINATION')
            branches=group['branches']
            need(group['group']==GROUPS[group_index] and [b['branch'] for b in branches]==['a','b'],'W09_GROUP_CENSUS')
            def release(branch):
                action={'index':1+2*group_index+int(branch['branch']=='b'),'group':group['group'],'branch':branch['branch'],
                    'scheduled_ns':scheduled,'deadline_ns':scheduled+120*10**9,'tx_id_hex':branch['tx_id_hex'],
                    'prepared':True,'preparation_timings':branch['preparation_timings'],
                    'outcome':'PENDING_UNKNOWN','first_submission_ns':None,'submit_observation':None,
                    'checkpoint_api_observed_ns':None,'checkpoint_api_height':None,'command_rows':[],
                    'live_observation':None,**{key:None for key in LIVE_TIMES}}
                directory=output/(group['group']+'-'+branch['branch']);directory.mkdir(mode=0o700)
                payment=run/'evidence/a5-w09-fixture'/group['group']/('branch-'+branch['branch']+'.bin')
                need(sha(payment)==branch['payment_sha256'],'W09_EXACT_PREPARED_BYTES')
                action['first_submission_ns']=time.monotonic_ns()
                if plan['mode']=='cec':
                    target_indices=(0,1) if branch['branch']=='a' else (2,3)
                    own_role='v003' if branch['branch']=='a' else 'v000'
                    argv=[str(paths['delivery']),str(run),own_role,contexts['network_id_hex'],contexts['config_hash_hex'],
                        contexts['profile_id_hex'],str(payment),branch['tx_id_hex'],str(directory)]
                    for i in target_indices:
                        v=validators[i];argv.extend([v['libp2p_peer_id'],v['listen_multiaddress'],str(i)])
                    argv.append('reserve-only-no-unlock')
                    action['command_rows'].append(command(plan,argv,group['group']+'-'+branch['branch']+'-delivery',15))
                    delivery=document(directory/'DELIVERY.json')
                    row=action['command_rows'][-1]
                    need(delivery.get('schema')=='cec-a5-w09-delivery-clock-v1'
                        and delivery.get('clock')=='CLOCK_MONOTONIC'
                        and delivery.get('time_namespace_inode')==os.stat('/proc/self/ns/time').st_ino
                        and row['started_ns']<=delivery.get('first_submission_ns',-1)
                        <=delivery.get('response_complete_ns',-1)<=row['finished_ns'],
                        'W09_ACTUAL_SUBMISSION_CLOCK')
                    action['first_submission_ns']=delivery['first_submission_ns']
                    action['reserved_signers']=list(target_indices)
                else:
                    index=0 if branch['branch']=='a' else 1
                    action['submit_observation']=request(validators[index]['api_listen_address'],{
                        'operation':'submit_payment','payment_b64':base64.b64encode(read(payment)).decode()})
                    action['first_submission_ns']=action['submit_observation']['started_ns']
                return action
            # Both exact prepared branches become eligible on this declared
            # tick. The observed execution skew is retained, never called zero.
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures=[pool.submit(release,branch) for branch in branches]
                actions=[];release_errors=[]
                for future in futures:
                    try:actions.append(future.result())
                    except BaseException as error:release_errors.append(error)
            trace['actions'].extend(actions)
            for action in actions:
                trace['commands'].extend(action.pop('command_rows'))
            atomic(trace_path,trace)
            if release_errors:raise release_errors[0]
            trace.setdefault('group_release_skew_ns',[]).append({
                'group':group['group'],'scheduled_ns':scheduled,
                'actual_skew_ns':max(a['first_submission_ns'] for a in actions)-min(a['first_submission_ns'] for a in actions)})
            if plan['mode']=='cec':
                for action in actions:
                    directory=output/(action['group']+'-'+action['branch'])
                    trace['commands'].append(command(plan,[str(paths['fixture']),'--verify-delivery',str(run),
                        action['group'],action['branch'],str(directory)],action['group']+'-'+action['branch']+'-strict-votes',30))
                    action['outcome']='STALLED_UNRESOLVED'
            atomic(trace_path,trace)
        trace['offered_end_ns']=arm+60*10**9;cutoff=trace['offered_end_ns']+120*10**9
        need(cutoff<plan['whole_deadline_ns'],'W09_DRAIN_WITHIN_WHOLE_DEADLINE')
        while time.monotonic_ns()<cutoff and not STOP_REQUESTED:
            for action in trace['actions']:
                if time.monotonic_ns()>=cutoff:break
                observed=request(validators[0]['api_listen_address'],{'operation':'get_payment_status','tx_id_hex':action['tx_id_hex']})
                data=validate_status_response(observed['response'],action['tx_id_hex'])
                trace['polls'].append({'index':action['index'],**observed})
                if isinstance(data,dict) and data.get('status')=='CHECKPOINTED' and action['checkpoint_api_observed_ns'] is None:
                    action['checkpoint_api_observed_ns']=observed['finished_ns'];action['checkpoint_api_height']=data.get('checkpoint_height')
                    action['outcome']='CHECKPOINT_CANDIDATE_REPLAY_REQUIRED' if observed['finished_ns']<=action['deadline_ns'] else 'LATE_CHECKPOINT_CANDIDATE_REPLAY_REQUIRED'
                    need(plan['mode']=='bft-control','W09_PARTIAL_SETS_UNEXPECTED_FINALITY')
                    live_path=output/(action['group']+'-'+action['branch']+'-live.json')
                    lease=plan['fixture_job']['borrowed_lease']
                    row=command(plan,[str(paths['fixture']),'--observe-live',str(run),action['group'],
                        action['branch'],str(live_path),str(lease['owner_pid']),str(lease['descriptor'])],
                        action['group']+'-'+action['branch']+'-live-observe',30)
                    trace['commands'].append(row)
                    live=document(live_path);action.update(validate_live(live,action,plan,row))
                    action['live_observation']={'path':str(live_path),'sha256':sha(live_path)}
            need(len(trace['polls'])<=4*180,'W09_POLL_BOUND')
            atomic(trace_path,trace);time.sleep(1)
        need(not STOP_REQUESTED,'W09_EXTERNAL_TERMINATION')
        trace['cutoff_ns']=cutoff;trace['finished_ns']=time.monotonic_ns()
        trace['state']='OBSERVATION_COMPLETE';trace['census']={
            'offered':4,'prepared':4,'submitted':len(trace['actions']),'still_pending':sum(a['checkpoint_api_observed_ns'] is None for a in trace['actions']),
            'checkpoint_candidates':sum(a['checkpoint_api_observed_ns'] is not None for a in trace['actions']),
            'stalled':4 if plan['mode']=='cec' else 0,
            'timed_out':sum(a['checkpoint_api_observed_ns'] is None or a['checkpoint_api_observed_ns']>a['deadline_ns'] for a in trace['actions']),
            'rejected':None,'reserved':4 if plan['mode']=='cec' else None,'receipt_final':0 if plan['mode']=='cec' else None,
            'checkpoint_final':None,'spendable_again':None,'unknown':sum(a['outcome']=='PENDING_UNKNOWN' for a in trace['actions']),
            'scope':'checkpoint API candidates are not counted as independently committed; signed replay must join first'}
    except BaseException as error:
        trace['state']='FAIL';trace['failure_code']=str(error) if isinstance(error,Failure) else type(error).__name__
        trace['finished_ns']=time.monotonic_ns();atomic(trace_path,trace);raise
    atomic(trace_path,trace)
    return trace

PENDING_RESTORE_FLAGS=('post_remote_journal_restored','same_owner_wrapping_identity','restored_reopened',
    'restored_exact_retry','restored_pending_intent','restored_full_original_input_locks',
    'restored_signed_history_scan','restored_zero_spendable_full_pending',
    'reselection_refused_insufficient','original_and_restored_journals_unchanged')

def validate_status_response(response,tx):
    if response is None:return None
    need(type(response)is dict and set(response)=={'ok','code','data'} and type(response['ok'])is bool,
         'W09_STATUS_ENVELOPE')
    if response['ok'] is False:
        need(type(response['code'])is str and re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}',response['code'])
            and response['data'] is None,'W09_STATUS_ENVELOPE')
        return None
    data=response['data']
    need(response['code'] is None and type(data)is dict
        and set(data)=={'tx_id_hex','status','receipt_b64','checkpoint_height','last_error'}
        and data['tx_id_hex']==tx and data['status'] in
            ('UNKNOWN','PENDING_UNKNOWN','FINAL_NOT_YET_SPENDABLE','CHECKPOINTED')
        and (data['receipt_b64'] is None or type(data['receipt_b64'])is str)
        and (data['checkpoint_height'] is None or type(data['checkpoint_height'])is int
            and data['checkpoint_height']>0)
        and (data['last_error'] is None or type(data['last_error'])is str
            and re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}',data['last_error'])),
        'W09_STATUS_SHAPE_OR_VOCABULARY')
    # UNKNOWN on v000 for branch b is the actual unselected-peer observation.
    # It neither becomes PENDING nor replaces strict remote-vote/replay evidence.
    return data

def validate_stopped_oracle(oracle,trace,manifest_hash):
    need(type(oracle)is dict and oracle.get('schema')=='cec-a5-w09-replay-oracle-v1'
        and oracle.get('state')=='PASS' and oracle.get('mode')==trace.get('mode')
        and trace.get('mode') in ('cec','bft-control')
        and oracle.get('run_id')==trace['run_id'] and oracle.get('manifest_sha256')==manifest_hash
        and type(oracle.get('validators'))is list and len(oracle['validators'])==4,
        'W09_STOPPED_STRICT_ORACLE')
    actions=trace['actions'];expected={(a['group'],a['branch']):a['tx_id_hex'] for a in actions}
    need(len(actions)==4 and set(expected)=={(g,b) for g in GROUPS for b in ('a','b')}
        and len(set(expected.values()))==4,'W09_REPLAY_ACTION_JOIN')
    for index,row in enumerate(oracle['validators']):
        need(type(row)is dict and row.get('operator_id')==f'v{index:03}'
            and type(row.get('groups'))is list and [g.get('group') for g in row['groups']]==list(GROUPS),
            'W09_REPLAY_GROUP_CENSUS')
        for group in row['groups']:
            need(type(group.get('branches'))is list and [b.get('branch') for b in group['branches']]==['a','b']
                and type(group.get('included_branches'))is int
                and group['included_branches']==(0 if trace['mode']=='cec' else 1),
                'W09_CEC_SAFE_STALL' if trace['mode']=='cec' else 'W09_CONTROL_LIVE_WINNER_REQUIRED')
            need(sum(b.get('independently_committed') is True for b in group['branches'])==group['included_branches'],
                'W09_REPLAY_FINALITY_JOIN')
            for branch in group['branches']:
                tx=expected[(group['group'],branch['branch'])]
                need(branch.get('tx_id_hex')==tx and type(branch.get('independently_committed'))is bool
                    and (type(branch.get('height'))is int and branch['height']>0
                        if branch['independently_committed'] else branch.get('height') is None),
                    'W09_REPLAY_ACTION_JOIN')
                selected=(index in (0,1) if branch['branch']=='a' else index in (2,3))
                need(branch.get('selected_reservation_retained') is (True if trace['mode']=='cec' and selected else None),
                    'W09_SELECTED_RESERVATION_JOIN')
                wallet=branch.get('wallet_value')
                if index!=0:
                    need(wallet is None,'W09_WALLET_OWNER_JOIN');continue
                need(type(wallet)is dict and all(wallet.get(k) is True for k in
                    ('recipient_declared_value_matches','sender_value_consistent_with_signed_state',
                     'pending_journal_retained_before_scan','signed_history_scan')),
                    'W09_STOPPED_WALLET_EVIDENCE')
                committed=branch['independently_committed'];cec=trace['mode']=='cec'
                need(wallet.get('recipient_spendable_again') is committed
                    and wallet.get('unresolved_input_still_locked') is cec
                    and wallet.get('verified_conflict') is (not cec and not committed)
                    and wallet.get('retained_noncheckpointed_operation') is (not committed),
                    'W09_STOPPED_WALLET_STATE')
                pending=wallet.get('pending_restore_oracle')
                basic={'schema','state','tx_id_hex'}
                need(type(pending)is dict and pending.get('schema')=='cec-a5-w09-pending-restore-oracle-v1'
                    and pending.get('tx_id_hex')==tx and pending.get('state')==('PASS' if cec else 'NOT_APPLICABLE')
                    and set(pending)==(basic|set(PENDING_RESTORE_FLAGS) if cec else basic)
                    and (not cec or all(pending[k] is True for k in PENDING_RESTORE_FLAGS)),
                    'W09_PENDING_RESTORE_ORACLE')
    by_index={a['index']:a for a in actions}
    for poll in trace.get('polls',[]):
        need(poll.get('index') in by_index,'W09_STATUS_ACTION_JOIN')
        validate_status_response(poll.get('response'),by_index[poll['index']]['tx_id_hex'])
    return {b['tx_id_hex']:b for g in oracle['validators'][0]['groups'] for b in g['branches']}

def after_stopped(*,S,B,run,directory,authority_value,replay,plan_hash):
    need(type(replay)is dict and replay.get('status')=='PASS' and replay.get('validators')==4
        and replay.get('verified',{}).get('status')=='VERIFIED_SIGNED_FULL_REPLAY'
        and type(replay.get('height'))is int and 1<=replay['height']<=512,'W09_FULL_SIGNED_REPLAY')
    output=run.path/'evidence/a5-w09-readiness'
    trace_path=output/'trace.json';trace=document(trace_path,16*1024**2)
    need(trace.get('schema')==TRACE and trace.get('state')=='OBSERVATION_COMPLETE'
        and trace.get('run_id')==run.manifest['run_id'] and trace.get('manifest_sha256')==run.manifest_hash
        and trace.get('plan_sha256')==plan_hash and len(trace.get('actions',[]))==4,'W09_COMPLETE_TRACE_CONTEXT')
    relative=Path(replay['evidence'])
    need(not relative.is_absolute() and '..' not in relative.parts,'W09_REPLAY_EVIDENCE_SCOPE')
    oracle_path=output/'signed-stopped-oracle.json'
    role=authority_value['roles']['fixture']
    raw,_=S.command('w09-stopped-strict-oracle',[role['path'],'--verify-replay',str(run.path),
        str(run.path/relative),str(replay['height']),str(oracle_path)],role['sha256'],S.remaining(120),65536,workers=2)
    oracle=S.parsed(raw,65536)
    need(document(oracle_path)==oracle,'W09_STOPPED_STRICT_ORACLE')
    actual=validate_stopped_oracle(oracle,trace,run.manifest_hash)
    for action in trace['actions']:
        evidence=actual[action['tx_id_hex']]
        action['independently_committed']=evidence['independently_committed']
        action['verified_height']=evidence['height']
        action['wallet_value']=evidence['wallet_value']
        live_complete=action.get('recipient_respend_ready_ns')
        need((live_complete is not None) == (trace['mode']=='bft-control' and evidence['independently_committed']),
             'W09_LIVE_AND_STOPPED_OUTCOME_JOIN')
        action['verified_outcome']='CHECKPOINT_FINAL' if evidence['independently_committed'] else (
            'STALLED_UNRESOLVED' if trace['mode']=='cec' else 'CONFLICT_LOSER_RETAINED')
    trace['signed_stopped_oracle_sha256']=sha(oracle_path)
    trace['census']['checkpoint_final']=sum(a['independently_committed'] for a in trace['actions'])
    trace['census']['spendable_again']=trace['census']['checkpoint_final']
    trace['census']['still_pending']=sum(a['wallet_value']['unresolved_input_still_locked'] for a in trace['actions'])
    trace['census']['conflicted']=sum(a['wallet_value']['verified_conflict'] for a in trace['actions'])
    trace['census']['retained_noncommitted']=sum(a['wallet_value']['retained_noncheckpointed_operation'] for a in trace['actions'])
    trace['census']['scope']='orthogonal finite populations; finality/value joined to actual signed replay after native stop'
    trace['state']='PASS';atomic(trace_path,trace)
    return {'schema':'cec-a5-w09-driver-checked-v1','state':'PASS','run_id':trace['run_id'],'purpose':trace['purpose'],
        'manifest_sha256':trace['manifest_sha256'],'trace_sha256':sha(trace_path),
        'signed_stopped_oracle_sha256':sha(oracle_path),'warmup_actions':1,'measured_actions':4,
        'census':trace['census'],'scope':('measured declaration; strict collection/resource/privacy export remains required' if trace['purpose']==MEASURED else 'readiness only; strict collection/resource/privacy export remains required')}


def main():
    global STOP_REQUESTED
    def stopped(_signum,_frame):
        global STOP_REQUESTED;STOP_REQUESTED=True
    signal.signal(signal.SIGTERM,stopped);signal.signal(signal.SIGINT,stopped)
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--plan',type=Path,required=True)
    args=parser.parse_args()
    try:driver(args.plan)
    except BaseException:raise SystemExit('CEC_A5_W09_DRIVER_FAILED_PRIVATE_DETAILS_SUPPRESSED')

if __name__=='__main__':main()
