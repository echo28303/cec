#!/usr/bin/env python3
"""Fixed genuine memo payment; capture is not native/privacy acceptance."""
from __future__ import annotations
import base64, hashlib, http.client, importlib.util, json, os, re, signal, stat, sys, time, types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
SELF='crates/cec-lab/tests/a4_successor_privacy_native.py'
HELPER='crates/cec-wallet/src/private_output_tests.rs'
ROLE='privacy_wallet_lib_test'
CASE='a4-privacy-memo-01'
PURPOSE='PRIVACY_BOUNDARY_MEMO_WITNESS_DEFAULT_SURFACES'
SCHEMA='cec-a4-privacy-memo-native-v1'
AUTHORITY_SCHEMA='cec-a4-privacy-memo-authority-v1'
SCOPE='A4_PRIVACY_MEMO_COMPONENT_ONLY_NATIVE_NOT_RUN'
SELECTORS=('private_output_tests::native_privacy_memo_prepare_for_declared_run',
           'private_output_tests::native_stopped_memo_witness_surface_scan')
MAX_JSON=1024*1024
NS=10**9
SCHEDULE={'whole_seconds':600,'prepare_seconds':90,'observe_seconds':120,'max_history_height':4096}
CLASSES={'node_stdout','node_stderr','engine_stdout','engine_stderr','api','metrics','wallet_output','export'}
class Failure(Exception): pass
def need(ok,code):
    if not ok:raise Failure(code)
def digest(v):return type(v)is str and re.fullmatch('[0-9a-f]{64}',v)is not None
def encoded(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def parse(raw):
    def pairs(items):
        out={}
        for k,v in items:need(k not in out,'PRIVACY_DUPLICATE_JSON');out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False,'PRIVACY_JSON_NUMBER'))
def source(relative):
    spec=importlib.util.spec_from_file_location('privacy_'+Path(relative).stem,ROOT/relative)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def reference(v):
    need(type(v)is dict and set(v)=={'path','sha256'} and type(v['path'])is str
        and Path(v['path']).is_absolute() and '..'not in Path(v['path']).parts
        and digest(v['sha256']),'PRIVACY_REFERENCE');return v

def shape(v):
    need(type(v)is dict and set(v)=={'schema','case','run_id','manifest_sha256','authority',
        'wallet_binary_sha256','sender_config','recipient_config','payment_request','schedule'}
        and v['schema']==SCHEMA and v['case']==CASE and v['schedule']==SCHEDULE,'PRIVACY_DECLARATION_FIELDS')
    need(type(v['run_id'])is str and re.fullmatch('[0-9a-f]{32}',v['run_id'])
        and digest(v['manifest_sha256'])and digest(v['wallet_binary_sha256']),'PRIVACY_DECLARATION_BINDING')
    for k in ('authority','sender_config','recipient_config','payment_request'):reference(v[k])
    return v

def read(path,maximum=MAX_JSON,*,private=True,empty=False):
    path=Path(path);need(path.is_absolute()and path.resolve(strict=True)==path,'PRIVACY_CANONICAL_READ')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,'rb')as f:
        before=os.fstat(f.fileno())
        def identity(s):return(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(stat.S_ISREG(before.st_mode)and before.st_nlink==1 and before.st_uid==os.getuid()
            and before.st_mode&(0o077 if private else 0o022)==0
            and (0 if empty else 1)<=before.st_size<=maximum,'PRIVACY_READ_IDENTITY')
        raw=f.read(maximum+1);need(len(raw)==before.st_size and identity(before)==identity(os.fstat(f.fileno()))==identity(path.lstat()),'PRIVACY_READ_CHANGED');return raw

def ref(path,*,empty=False):return {'path':str(path),'sha256':hashlib.sha256(read(path,64*1024**2,empty=empty)).hexdigest()}
def bound(v,*,maximum=MAX_JSON):
    reference(v);raw=read(v['path'],maximum)
    need(hashlib.sha256(raw).hexdigest()==v['sha256'],'PRIVACY_REFERENCE_CHANGED');return raw

def new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,'wb')as f:f.write(raw);f.flush();os.fsync(f.fileno())

def authority_record(reference, B):
    need(type(reference) is dict and set(reference) == {"path", "sha256"}
         and type(reference["path"]) is str and digest(reference["sha256"]), "PRIVACY_AUTHORITY_REFERENCE")
    path = B.canonical(Path(reference["path"]), B.SUPPORT / "evidence")
    need(B.sha(path) == reference["sha256"], "PRIVACY_AUTHORITY_CHANGED")
    return B.read_json(path)



ARTIFACT_HELPER_SHA256 = "b01c0eb41dd1c6c3d7a493efb6d9e006f8d9783930231dd62027b230c1a4596e"
CANONICAL_ARTIFACT_STORE = Path("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store")

def shared_image(path, expected, size, *, hold=False):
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
    retained = False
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
        if hold:
            os.lseek(fd,0,os.SEEK_SET)
            retained = True
            return fd
    finally:
        if not retained:
            os.close(fd)

def image(record, path, source_map, B):
    need(type(record) is dict and set(record) == {"path", "sha256", "bytes", "source", "selectors", "scanner_descriptor"}
         and record["source"] == HELPER and record["selectors"] == list(SELECTORS)
         and digest(record["sha256"])
         and type(record["path"]) is str and Path(record["path"]).is_absolute()
         and ".." not in Path(record["path"]).parts
         and type(record["bytes"]) is int and 1 <= record["bytes"] <= 2*1024**3
         and HELPER in source_map, "PRIVACY_HELPER_ROLE")
    path = B.canonical(Path(path), B.ROOT / ".local")
    meta = path.stat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
         and meta.st_mode & 0o022 == 0 and meta.st_mode & 0o111 != 0
         and meta.st_size == record["bytes"], "PRIVACY_QUALIFIED_HELPER_CHANGED")
    if meta.st_nlink == 1:
        need(B.sha(path) == record["sha256"], "PRIVACY_QUALIFIED_HELPER_CHANGED")
    else:
        shared_image(path, record["sha256"], record["bytes"])
    descriptor = authority_record(record["scanner_descriptor"], B)
    need(descriptor.get("schema") == "cec-native-validation-wallet-scanner-freeze-v1"
         and descriptor.get("status") == "QUALIFIED_PUBLIC_WALLET_TEST_IMAGE_ACTUAL_SCAN_NOT_RUN"
         and descriptor.get("image", {}).get("sha256") == record["sha256"]
         and descriptor["image"].get("bytes") == record["bytes"]
         and descriptor.get("test_evidence", {}).get("result") == "PASS"
         and descriptor["test_evidence"].get("exit_code") == 0
         and descriptor["test_evidence"].get("timed_out_or_interrupted") is False,
         "PRIVACY_QUALIFIED_WALLET_LIB_TEST")
    return path


def validate_authority(value, plan, freezes, B, run=None):
    """Validate the reviewed compilation authority, then its fixed runtime copy."""
    fields = {"schema", "state", "source_commit", "source_sha256", "build_freeze", "driver_freeze",
              "network_freeze", "roles", "qualification", "independent_review"}
    need(type(value) is dict and set(value) == fields and value["schema"] == AUTHORITY_SCHEMA
         and value["state"] == "REVIEWED_COMPONENT_PASS_NATIVE_NOT_RUN", "PRIVACY_AUTHORITY_SCHEMA")
    need(type(value["source_commit"]) is str and re.fullmatch("[0-9a-f]{40}", value["source_commit"])
         and type(value["source_sha256"]) is dict and {SELF, HELPER, "scripts/cec_checkpoints.py"} <= value["source_sha256"].keys()
         and all(type(k) is str and not Path(k).is_absolute() and ".." not in Path(k).parts and digest(v)
                 for k, v in value["source_sha256"].items())
         and value["source_sha256"] == freezes["source_sha256"], "PRIVACY_FULL_SOURCE_BINDING")
    for name in ("build_freeze", "driver_freeze", "network_freeze"):
        ref = value[name]
        need(type(ref) is dict and set(ref) == {"path", "sha256"} and type(ref["path"]) is str
             and digest(ref["sha256"]), "PRIVACY_FREEZE_REFERENCE")
    need(value["build_freeze"] == plan["input"]["build_freeze"]
         and value["driver_freeze"]["sha256"] == freezes["driver_freeze_sha256"]
         and value["network_freeze"]["sha256"] == freezes["network_freeze_sha256"], "PRIVACY_FREEZE_BINDING")
    build = authority_record(value["build_freeze"], B)
    network = authority_record(value["network_freeze"], B)
    driver, _, _ = B.resolve_driver_freeze(Path(value["driver_freeze"]["path"]), value["driver_freeze"]["sha256"])
    need(build.get("source_commit") == driver.get("git_head") == value["source_commit"]
         and build.get("source_files") == network.get("source_sha256") == value["source_sha256"],
         "PRIVACY_SOURCE_COMMIT_AND_BUILD_JOIN")
    need(type(value["roles"]) is dict and set(value["roles"]) == {ROLE}, "PRIVACY_EXACT_TEST_ONLY_ROLE")
    record = value["roles"][ROLE]
    path = image(record, record.get("path") if type(record) is dict else "", value["source_sha256"], B)
    descriptor = authority_record(record["scanner_descriptor"], B)
    need(descriptor.get("source_commit") == value["source_commit"], "PRIVACY_IMAGE_SOURCE_COMMIT")
    bindings = {key: value[key] for key in ("source_commit", "source_sha256", "build_freeze", "driver_freeze", "network_freeze")}
    bindings["role_sha256"] = {ROLE: record["sha256"]}
    qualification = authority_record(value["qualification"], B)
    need(type(qualification) is dict and set(qualification) == set(bindings) | {"schema", "state", "scope", "commands"}
         and qualification["schema"] == "cec-a4-privacy-memo-component-qualification-v1"
         and qualification["state"] == "PASS" and qualification["scope"] == SCOPE
         and all(qualification[key] == expected for key, expected in bindings.items()), "PRIVACY_QUALIFICATION_BINDINGS")
    B.pinned_evidence(qualification["commands"])
    review = authority_record(value["independent_review"], B)
    need(type(review) is dict and set(review) == set(bindings) | {"schema", "state", "scope", "qualification", "findings", "review_evidence"}
         and review["schema"] == "cec-a4-privacy-memo-independent-review-v1"
         and review["state"] == "ACCEPT" and review["scope"] == SCOPE and review["findings"] == []
         and review["qualification"] == value["qualification"]
         and all(review[key] == expected for key, expected in bindings.items()), "PRIVACY_INDEPENDENT_REVIEW_BINDINGS")
    ref = review["review_evidence"]
    need(type(ref) is dict and set(ref) == {"path", "sha256"} and digest(ref["sha256"]), "PRIVACY_REVIEW_REFERENCE")
    evidence = B.canonical(Path(ref["path"]), B.SUPPORT / "evidence")
    need(B.sha(evidence) == ref["sha256"] and 1 <= evidence.stat().st_size <= 1024*1024, "PRIVACY_REVIEW_EVIDENCE_CHANGED")
    for relative in (SELF, HELPER):
        need(B.sha(B.ROOT / relative) == value["source_sha256"][relative], "PRIVACY_CONTROLLER_SOURCE_CHANGED")
    if run is not None:
        need(run.manifest["code_commit"] == value["source_commit"], "PRIVACY_RUN_SOURCE_COMMIT_JOIN")
        path = image(record, run.path / "bin" / ROLE, value["source_sha256"], B)
    return {ROLE: path}


PRIVATE_FIELDS={'amount','amount_atomic','amounts','balance','balances','spendable','pending',
                'guarded','seed','memo','witness','private_value','note_value','payment_request'}

def complete_payment_backlog(value):
    """Accept the historical prefix schema or current exact durable aggregate.

    Privacy coverage requires available observations. An unavailable aggregate
    remains explicitly unavailable rather than being replaced by zero counters.
    """
    need(type(value)is dict,'PRIVACY_HEALTH_BACKLOG')
    if value.get('schema')=='cec-local-payment-backlog-v2':
        need(set(value)=={'schema','scope','state','observation','pending_total','final_total',
            'retained_total','scanned_keys','unavailable_reason'}
            and value['scope']=='local_retained_cec_payments'
            and value['state']=='complete'and value['observation']=='durable_aggregate'
            and type(value['scanned_keys'])is int and value['scanned_keys']==0
            and value['unavailable_reason']is None
            and all(type(value[key])is int and 0<=value[key]<2**64
                for key in ('pending_total','final_total','retained_total'))
            and value['pending_total']+value['final_total']<=value['retained_total'],
            'PRIVACY_HEALTH_BACKLOG')
    else:
        need(set(value)=={'schema','scope','state','pending_total','final_total',
            'pending_observed','final_observed','examined','limit','unavailable_reason'}
            and value['schema']=='cec-local-payment-backlog-v1'
            and value['unavailable_reason']is None,'PRIVACY_HEALTH_BACKLOG')
    return True

def amount_context(value,*,metrics=False):
    """Exact field context oracle, separate from canary material matching.

    Allowed metric counters are public aggregates validated by Matrix; this does
    not claim to detect deliberate numeric leakage disguised as legal counters.
    """
    def walk(item,path=()):
        if type(item)is dict:
            for key,child in item.items():
                need(type(key)is str and key.lower()not in PRIVATE_FIELDS,'PRIVACY_PRIVATE_AMOUNT_FIELD')
                need(key!='value' or metrics and 'storage'in path,'PRIVACY_UNDECLARED_VALUE_FIELD')
                walk(child,path+(key,))
        elif type(item)is list:
            for child in item:walk(child,path)
        else:need(item is None or type(item)in(str,int,bool),'PRIVACY_SCALAR_TYPE')
    walk(value);return True

def api_shape(operation,value,context):
    need(type(value)is dict and set(value)=={'ok','code','data'}and type(value['ok'])is bool,'PRIVACY_API_ENVELOPE')
    if operation in ('malformed','unauthenticated_metrics'):
        need(value=={'ok':False,'code':'MALFORMED'if operation=='malformed'else 'LOCAL_AUTH_REQUIRED','data':None},'PRIVACY_EXPECTED_REJECTION');return
    need(value['ok']is True and value['code']is None and type(value['data'])is dict,'PRIVACY_API_AVAILABLE_REQUIRED')
    d=value['data'];tx=context.get('tx_id_hex')
    if operation=='get_metrics':
        need(hashlib.sha256(read(ROOT/'scripts/cec-api-matrix.py',private=False)).hexdigest()==context['matrix_source_sha256'],'PRIVACY_METRICS_ORACLE_SOURCE')
        matrix=source('scripts/cec-api-matrix.py');obj=object.__new__(matrix.Matrix);obj.metrics_shape(d)
        need(d['diagnostics']['available']is True and d['storage']['statistics_available']is True
            and all(v['value'] is not None and v['unavailable_reason'] is None for v in d['storage']['counters'].values())
            and all(v['value'] is not None and v['unavailable_reason'] is None for v in d['storage']['db_gauges'].values())
            and all(v['value'] is not None and v['unavailable_reason'] is None for row in d['storage']['column_families'] for key,v in row.items() if key!='name')
            and d['storage']['context']['run_id']==context['run_id']
            and all(d['storage']['context'][key]==context[key] for key in ('network_id_hex','config_hash_hex','profile_id_hex')),
            'PRIVACY_METRICS_CONTEXT')
        amount_context(value,metrics=True);return
    expected={
        'get_network':{'network_descriptor_b64','crypto_profile_b64','network_id_hex','config_hash_hex','profile_id_hex','genesis_hash_hex','engine_genesis_sha256_hex','mode'},
        'get_health':{'ready','height','state_hash_hex','config_hash_hex','profile_id_hex','signing_halted','reserve_count','reserve_budget','durable_sequence','backlog','payment_backlog','verification_active','verification_queued','version','version_hashes','disk','minimum_free_disk_bytes'},
        'submit_payment':{'tx_id_hex','status','receipt_b64','checkpoint_height','last_error'},
        'get_payment_status':{'tx_id_hex','status','receipt_b64','checkpoint_height','last_error'},
        'get_artifact':{'tx_id_hex','kind','artifact_b64'}}
    need(operation in expected and set(d)==expected[operation],'PRIVACY_API_OPERATION_FIELDS')
    if operation=='get_network':
        need(d['mode']=='cec'and all(d[key]==context[key]for key in('network_id_hex','config_hash_hex','profile_id_hex')),'PRIVACY_NETWORK_CONTEXT')
    if operation=='get_health':
        complete_payment_backlog(d['payment_backlog'])
        need(type(d['version_hashes']) is dict and set(d['version_hashes'])=={'node_binary_sha256','cargo_lock_sha256','crypto_lock_sha256','crypto_profile_sha256','native_observer_lock_sha256','version'}
            and all(type(d[key]) is int and 0<=d[key]<2**64 for key in ('reserve_count','reserve_budget','durable_sequence','backlog','verification_active','verification_queued','minimum_free_disk_bytes'))
            and all(type(d['disk'][key]) is int and 0<=d['disk'][key]<2**64 for key in ('available_bytes','free_bytes','total_bytes'))
            and d['disk']['available_bytes']<=d['disk']['free_bytes']<=d['disk']['total_bytes'], 'PRIVACY_HEALTH_COMPLETE_CONTEXT')
        need(d['ready']is True and d['signing_halted']is False and type(d['height'])is int and 2<=d['height']<=4096
            and d['disk'].get('status')=='AVAILABLE' and set(d['disk'])=={'available_bytes','free_bytes','total_bytes','scope','status'}
            and all(d[key]==context[key]for key in('config_hash_hex','profile_id_hex')),'PRIVACY_HEALTH_AVAILABLE')
    if operation in('submit_payment','get_payment_status','get_artifact'):
        need(d['tx_id_hex']==tx,'PRIVACY_API_EXACT_TX')
    if operation=='submit_payment':need(d['status']=='PENDING_UNKNOWN','PRIVACY_ONE_FRESH_ADMISSION')
    if operation=='get_payment_status':
        need(d['status']in('PENDING_UNKNOWN','FINAL_NOT_YET_SPENDABLE','CHECKPOINTED')and d['last_error']is None,'PRIVACY_PAYMENT_STATUS')
    if operation=='get_artifact':need(d['kind']=='receipt'and type(d['artifact_b64'])is str and d['artifact_b64'],'PRIVACY_REAL_RECEIPT')
    amount_context(value)

def probe(job):
    need(type(job)is dict and set(job)=={'schema','operation','address','parameters','token','context','raw_output','summary_output','source_sha256'}
        and job['schema']=='cec-a4-privacy-api-probe-v1','PRIVACY_PROBE_JOB')
    need(hashlib.sha256(read(ROOT/SELF,private=False)).hexdigest()==job['source_sha256'],'PRIVACY_PROBE_SOURCE_CHANGED')
    operation=job['operation'];allowed={'get_network','get_health','get_metrics','submit_payment','get_payment_status','get_artifact','get_checkpoint','malformed','unauthenticated_metrics'}
    need(operation in allowed and type(job['parameters'])is dict,'PRIVACY_PROBE_OPERATION')
    host,port=job['address'].rsplit(':',1);need(host=='127.0.0.1'and port.isdecimal()and 0<int(port)<65536,'PRIVACY_LOOPBACK_ONLY')
    context=job['context'];need(type(context)is dict and {'run_directory','run_id','network_id_hex','config_hash_hex','profile_id_hex','matrix_source_sha256','checkpoint_source_sha256'}<=set(context)
        and set(context)<={'run_directory','run_id','network_id_hex','config_hash_hex','profile_id_hex','matrix_source_sha256','checkpoint_source_sha256','tx_id_hex','height'},'PRIVACY_PROBE_EXACT_CONTEXT')
    run=Path(context['run_directory']);need(run.parent==ROOT/'.local/runs' and run.resolve(strict=True)==run,'PRIVACY_PROBE_RUN_SCOPE')
    runtime=run/'evidence'/('concurrent-'+CASE)/'runtime'
    for key in('raw_output','summary_output'):
        p=Path(job[key]);need(p.parent==runtime and p.resolve(strict=False)==p and not p.exists(),'PRIVACY_CAPTURE_SCOPE')
    token=None
    if operation=='get_metrics':
        token=bound(job['token'],maximum=64).decode();need(re.fullmatch('[0-9a-f]{64}',token),'PRIVACY_METRICS_TOKEN_FORMAT')
    else:need(job['token']is None,'PRIVACY_TOKEN_OPERATION')
    fields={'get_network':set(),'get_health':set(),'get_metrics':set(),'unauthenticated_metrics':set(),
        'submit_payment':{'payment_b64'},'get_payment_status':{'tx_id_hex'},'get_artifact':{'tx_id_hex','kind'},
        'get_checkpoint':{'height'},'malformed':set()}
    need(set(job['parameters'])==fields[operation],'PRIVACY_PROBE_PARAMETERS')
    request=encoded({'operation':'get_metrics'if operation=='unauthenticated_metrics'else operation,**job['parameters']})
    if operation=='malformed':request=b'{'
    headers={'Content-Type':'application/json','Connection':'close'}
    if token is not None:headers['Authorization']='Bearer '+token
    connection=http.client.HTTPConnection(host,int(port),timeout=8)
    try:
        connection.request('POST','/v0',body=request,headers=headers);response=connection.getresponse()
        raw=response.read(MAX_JSON+1)
        # Raw body is retained BEFORE decoding or acceptance; failed bodies stay private.
        new(Path(job['raw_output']),raw)
        need(response.status==200 and 0<len(raw)<=MAX_JSON,'PRIVACY_RAW_RESPONSE_BOUND')
        if token is not None:
            material=token.encode();need(not any(p in raw for p in(material,material.hex().encode(),base64.b64encode(material))),'PRIVACY_TOKEN_ECHO')
        if operation=='get_checkpoint':
            path='scripts/cec_checkpoints.py'
            helper_raw=read(ROOT/path,private=False)
            need(hashlib.sha256(helper_raw).hexdigest()==context['checkpoint_source_sha256'],
                 'PRIVACY_CHECKPOINT_SOURCE')
            codec=types.ModuleType('privacy_current_checkpoints')
            codec.__file__=str(ROOT/path)
            exec(compile(helper_raw,codec.__file__,'exec'),codec.__dict__)
            checkpoint=codec.data(raw,{'operation':operation,**job['parameters']},response.headers)
            need(checkpoint.height==context['height'],'PRIVACY_CHECKPOINT_HEIGHT')
            # The raw binary body above is the privacy scan input. This is only
            # a compact capture summary, with no native payload conversion.
            available=True;data={'height':checkpoint.height,'block_bytes':len(checkpoint.block),
                'commit_bytes':len(checkpoint.commit)}
        else:
            value=parse(raw);api_shape(operation,value,job['context'])
            available=value['ok'];data=value['data']
        new(Path(job['summary_output']),encoded({'schema':'cec-a4-privacy-api-capture-v1','status':'PASS',
            'operation':operation,'raw_response':ref(job['raw_output']),'bytes':len(raw),'amount_context':'PASS',
            'available':available,'data':data}))
    finally:connection.close()
    print('PRIVACY_API_CAPTURE_PASS')

def helper_job_shape(job):
    fields={'schema','action','run_directory','manifest_sha256','sender_config','recipient_config','request','private_directory','output','closed_marker','surfaces'}
    need(type(job)is dict and set(job)==fields and job['schema']=='cec-native-privacy-memo-job-v1'
        and job['action']in('prepare','stopped_scan') and digest(job['manifest_sha256']),'PRIVACY_NATIVE_JOB_SCHEMA')
    run=Path(job['run_directory']);private=run/'evidence'/('concurrent-'+CASE)/'private'
    need(run.is_absolute() and '..' not in run.parts and run.parent==ROOT/'.local/runs'
        and job['private_directory']==str(private) and Path(job['output']).parent==private,'PRIVACY_NATIVE_JOB_SCOPE')
    for key in ('sender_config','recipient_config','request'):reference(job[key])
    need(Path(job['request']['path']).parent==private and all(Path(job[key]['path']).is_relative_to(run/'wallet-configs') for key in ('sender_config','recipient_config')),'PRIVACY_NATIVE_JOB_PRIVATE_REFERENCES')
    rows=job['surfaces'];need(type(rows)is list and len(rows)<=4096,'PRIVACY_NATIVE_JOB_SURFACES')
    if job['action']=='prepare':need(job['closed_marker']is None and rows==[],'PRIVACY_PREPARE_FRESH_SCOPE')
    else:
        reference(job['closed_marker']);need(Path(job['closed_marker']['path']).is_relative_to(run/'evidence'/('concurrent-'+CASE)),'PRIVACY_NATIVE_JOB_CLOSED_SCOPE')
        need(rows and len({r['source']['path']for r in rows})==len(rows),'PRIVACY_NATIVE_JOB_UNIQUE_SURFACES')
        for row in rows:
            need(type(row)is dict and set(row)=={'source','class'} and row['class']in CLASSES,'PRIVACY_NATIVE_JOB_SURFACE_CLASS');reference(row['source'])
            path=Path(row['source']['path'])
            need(path.is_relative_to(run/'logs') or path.is_relative_to(run/'evidence'/('concurrent-'+CASE)/'runtime')
                or path.is_relative_to(ROOT.parent/'cec-support/evidence/lab')
, 'PRIVACY_NATIVE_JOB_SURFACE_ROOT')
        need(all(sum(r['class']==kind+'_'+stream for r in rows)==4 for kind in('node','engine')for stream in('stdout','stderr'))
            and all(any(r['class']==name for r in rows) for name in('api','metrics','wallet_output','export')),'PRIVACY_NATIVE_JOB_EXACT_COVERAGE')
    return job

def helper_exec(wrapper):
    need(type(wrapper)is dict and set(wrapper)=={'schema','action','role','job','source_sha256'}
        and wrapper['schema']=='cec-a4-privacy-helper-exec-v1'and wrapper['action']in('prepare','stopped_scan'),'PRIVACY_HELPER_EXEC_JOB')
    need(hashlib.sha256(read(ROOT/SELF,private=False)).hexdigest()==wrapper['source_sha256'],'PRIVACY_HELPER_EXEC_SOURCE')
    role=wrapper['role'];need(role['selectors']==list(SELECTORS)and role['source']==HELPER,'PRIVACY_HELPER_SELECTOR')
    path=Path(role['path']);need(path.is_relative_to(ROOT/'.local/runs')and path.name==ROLE,'PRIVACY_HELPER_RUNTIME_ROLE')
    meta=path.stat();need(stat.S_ISREG(meta.st_mode)and meta.st_uid==os.getuid()
        and meta.st_mode&0o022==0 and type(role['bytes'])is int and 1<=role['bytes']<=2*1024**3
        and meta.st_size==role['bytes'],'PRIVACY_HELPER_RUNTIME_IDENTITY')
    def version(info):return(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_nlink,
        info.st_size,info.st_mtime_ns,info.st_ctime_ns)
    if meta.st_nlink==1:
        need(path.is_absolute()and path.resolve(strict=True)==path,'PRIVACY_HELPER_RUNTIME_PATH')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    else:
        fd=shared_image(path,role['sha256'],role['bytes'],hold=True)
    try:
        opened=os.fstat(fd)
        need(version(meta)==version(opened),'PRIVACY_HELPER_RUNTIME_CHANGED')
        hashed=hashlib.sha256();remaining=role['bytes'];prefix=b''
        while remaining:
            chunk=os.read(fd,min(1024**2,remaining));need(bool(chunk),'PRIVACY_HELPER_RUNTIME_TRUNCATED')
            if not prefix:prefix=chunk[:4]
            hashed.update(chunk);remaining-=len(chunk)
        need(prefix==b'\x7fELF'and hashed.hexdigest()==role['sha256']
            and version(opened)==version(os.fstat(fd))==version(path.lstat()),'PRIVACY_HELPER_RUNTIME_HASH')
        job=helper_job_shape(parse(bound(wrapper['job'])));need(job['action']==wrapper['action'],'PRIVACY_HELPER_ACTION_JOIN')
        argv=[str(path),SELECTORS[0 if wrapper['action']=='prepare'else 1],'--exact','--ignored','--test-threads=1']
        env={'PATH':os.defpath,'LANG':'C','CEC_PRIVACY_MEMO_JOB':wrapper['job']['path'],
            'CEC_LAB_REPOSITORY':str(ROOT),'RAYON_NUM_THREADS':'2',
            'CEC_ARTIFACT_STORE':os.environ.get('CEC_ARTIFACT_STORE',str(CANONICAL_ARTIFACT_STORE))}
        need(path.resolve(strict=True)==path and version(opened)==version(os.fstat(fd))==version(path.lstat()),
            'PRIVACY_HELPER_RUNTIME_CHANGED')
        os.execve(fd,argv,env)
    finally:
        os.close(fd)

class NativePrivacySession:
    def __init__(self,*,S,B,C,lab,run,held,holders,net_fds,user_fd,items,accounting,client,owned,launch,directory,declaration,work_deadline,freezes):
        self.S,self.B,self.run,self.held,self.items,self.accounting=S,B,run,held,items,accounting
        self.net_fd,self.user_fd=net_fds['client'],user_fd
        self.declaration=shape(declaration);self.work_deadline=work_deadline;self.freezes=freezes
        self.authority=authority_record(declaration['authority'],B)
        paths=validate_authority(self.authority,S.PLAN,freezes,B,run)
        self.role={**self.authority['roles'][ROLE],'path':str(paths[ROLE])}
        self.directory=Path(directory);self.runtime=self.directory/'runtime';self.private=self.directory/'private'
        need(self.directory==run.path/'evidence'/('concurrent-'+CASE),'PRIVACY_FIXED_CASE_DIRECTORY')
        self.runtime.mkdir(mode=0o700);self.children=[];self.result={'schema':'cec-a4-privacy-memo-native-result-v1',
            'status':'RUNNING','performance_population':False,'native_gate_promotion':False,'stages':{}}
        self.context={'run_directory':str(run.path),'run_id':run.manifest['run_id'],
            'matrix_source_sha256':self.authority['source_sha256']['scripts/cec-api-matrix.py'],
            'checkpoint_source_sha256':self.authority['source_sha256']['scripts/cec_checkpoints.py'],
            'network_id_hex':run.manifest['network_id_hex'],'config_hash_hex':run.manifest['config_hash_hex'],'profile_id_hex':run.manifest['profile_id_hex']}
        for key in('sender_config','recipient_config','payment_request'):
            raw=bound(declaration[key]);p=Path(declaration[key]['path'])
            need(p.is_relative_to(run.path),'PRIVACY_PRIVATE_INPUT_SCOPE')
            if key!='payment_request':need(run.manifest['immutable_files_sha256'].get(str(p.relative_to(run.path)))==declaration[key]['sha256'],'PRIVACY_INITIALIZER_PIN')
        request=self.private/'payment-request.json';new(request,bound(declaration['payment_request']))
        self.request=ref(request);self.serial=0
    def continuity(self,live=True):
        self.held.assert_held(self.run)
        for relative,pin in self.authority['source_sha256'].items():
            need(hashlib.sha256(read(ROOT/relative,8*1024**2,private=False)).hexdigest()==pin,'PRIVACY_SOURCE_CHANGED')
        if live:self.S.daemons_live(self.run,self.items)
    def until(self,seconds,*,final=False):
        return min(self.S.PLAN['work_deadline_ns']if final else self.work_deadline,self.S.now_ns()+seconds*NS)
    def child(self,label,argv,pin,until,*,driver=False):
        before=len(self.S.OWNED)
        try:
            item=self.S.start_exec(label,self.net_fd,self.user_fd,argv,pin,workers=2)
            if driver:self.accounting.tag(item['child'],'driver')
        finally:
            for item in self.S.OWNED[before:]:
                if not any(item is old for old in self.children):self.children.append(item)
        code=self.S.reap(item,until/NS)
        need(code==0 and item['record']['reaped']is True and item['record']['identity_absent']is True,'PRIVACY_CLIENT_TERMINAL')
        return item
    def python(self,label,mode,job,until,*,driver=False):
        image=self.S.PLAN['input']['tool_images']['python']
        return self.child(label,[image['path'],'-I','-B',str(ROOT/SELF),mode,str(job)],image['sha256'],until,driver=driver)
    def helper_job(self,action,*,surfaces=None,marker=None):
        job={'schema':'cec-native-privacy-memo-job-v1','action':action,'run_directory':str(self.run.path),
            'manifest_sha256':self.run.manifest_hash,'sender_config':self.declaration['sender_config'],
            'recipient_config':self.declaration['recipient_config'],'request':self.request,
            'private_directory':str(self.private),'output':str(self.private/(action+'-result.json')),
            'closed_marker':marker,'surfaces':surfaces or []}
        path=self.private/(action+'-job.json');new(path,encoded(job))
        wrapper={'schema':'cec-a4-privacy-helper-exec-v1','action':action,'role':self.role,'job':ref(path),
            'source_sha256':self.authority['source_sha256'][SELF]}
        outer=self.private/(action+'-exec.json');new(outer,encoded(wrapper));return path,outer
    def capture(self,index,operation,parameters,until):
        self.serial+=1;label=f'privacy-api-{self.serial:03}'
        validator=self.run.manifest['validators'][index]
        token=ref(self.run.path/'validators'/validator['operator_id']/'metrics-token')if operation=='get_metrics'else None
        job={'schema':'cec-a4-privacy-api-probe-v1','operation':operation,'address':validator['api_address'],
            'parameters':parameters,'token':token,'context':self.context,
            'raw_output':str(self.runtime/(label+'.json')),'summary_output':str(self.runtime/(label+'-summary.json')),
            'source_sha256':self.authority['source_sha256'][SELF]}
        path=self.private/(label+'-job.json');new(path,encoded(job));self.python(label,'--api-probe',path,until)
        value=parse(read(job['summary_output']));need(value['status']=='PASS','PRIVACY_API_CAPTURE_RESULT')
        self.result['stages'].setdefault('api_captures',[]).append({'source':value['raw_response'],
            'class':'metrics'if operation=='get_metrics'else 'api','operation':operation,'bytes':value['bytes'],'available':value['available']})
        return value['data']
    def metrics(self,phase,until):
        for index in range(4):self.capture(index,'get_metrics',{},until)
        self.result['stages'].setdefault('live_metrics_phases',[]).append(phase)
    def receive(self,tx,until):
        label=f'privacy-recipient-{self.serial:03}';self.serial+=1
        item=self.child(label,[self.run.binary('wallet'),'receive','--config',self.declaration['recipient_config']['path'],
            '--tx-id',tx,'--request',self.request['path']],self.declaration['wallet_binary_sha256'],until)
        value=parse(self.S.read_output(item,MAX_JSON));amount_context(value)
        need(set(value)=={'tx_id_hex','state','receipt_independently_verified','checkpoint_height_verified'}
            and value['tx_id_hex']==tx and value['receipt_independently_verified']is True
            and value['state']in('FINAL_NOT_YET_SPENDABLE','CHECKPOINTED')
            and type(value['checkpoint_height_verified'])is int,'PRIVACY_REAL_RECIPIENT')
        self.result['stages'].setdefault('recipient_observations',[]).append(value);return value
    def execute(self):
        try:
            self.continuity();until=self.until(90)
            for index in range(4):
                self.capture(index,'get_network',{},until);self.capture(index,'get_health',{},until)
            self.metrics('before_payment',until)
            self.capture(0,'unauthenticated_metrics',{},until);self.capture(0,'malformed',{},until)
            _,outer=self.helper_job('prepare');self.python('privacy-prepare','--helper-exec',outer,until,driver=True)
            prepared=parse(read(self.private/'prepare-result.json'))
            need(set(prepared)=={'schema','run_id','tx_id_hex','payment_sha256','nonzero_memo_verified','unpublished_witness_verified','ovk_scopes','pending_journal_retained'}
                and prepared['schema']=='cec-native-privacy-memo-prepared-v1'and prepared['run_id']==self.run.manifest['run_id']
                and all(prepared[k]is True for k in('nonzero_memo_verified','unpublished_witness_verified','pending_journal_retained'))
                and prepared['ovk_scopes']==4 and digest(prepared['tx_id_hex']),'PRIVACY_PREPARE_RESULT')
            tx=prepared['tx_id_hex'];self.context['tx_id_hex']=tx;payment=read(self.private/'payment.bin',65536)
            need(hashlib.sha256(payment).hexdigest()==prepared['payment_sha256'],'PRIVACY_EXACT_PAYMENT_BYTES')
            self.result['stages']['native_prepared']=prepared;until=self.until(120)
            self.capture(1,'submit_payment',{'payment_b64':base64.b64encode(payment).decode()},until)
            # Durable node relay is ordinary. No reprepare/re-sign/reset on missing receipt.
            for attempt in range(24):
                self.continuity();status=self.capture(1,'get_payment_status',{'tx_id_hex':tx},until)
                if status['status']in('FINAL_NOT_YET_SPENDABLE','CHECKPOINTED'):break
                need(self.S.now_ns()<until,'PRIVACY_PUBLICATION_TIMEOUT');time.sleep(min(2,self.S.remaining(2)))
            else:raise Failure('PRIVACY_PUBLICATION_TIMEOUT')
            for attempt in range(24):
                self.continuity();remote=self.capture(2,'get_payment_status',{'tx_id_hex':tx},until)
                if remote['status']in('FINAL_NOT_YET_SPENDABLE','CHECKPOINTED'):break
                need(self.S.now_ns()<until,'PRIVACY_RECIPIENT_RECEIPT_TIMEOUT');time.sleep(min(2,self.S.remaining(2)))
            else:raise Failure('PRIVACY_RECIPIENT_RECEIPT_TIMEOUT')
            self.capture(2,'get_artifact',{'tx_id_hex':tx,'kind':'receipt'},until)
            observation=self.receive(tx,until);self.metrics('after_receipt',until)
            for attempt in range(24):
                if observation['state']=='CHECKPOINTED':break
                need(self.S.now_ns()<until,'PRIVACY_INCLUSION_TIMEOUT');time.sleep(min(2,self.S.remaining(2)))
                observation=self.receive(tx,until)
            else:raise Failure('PRIVACY_INCLUSION_TIMEOUT')
            self.context['height']=observation['checkpoint_height_verified']
            self.capture(2,'get_checkpoint',{'height':self.context['height']},until)
            self.metrics('after_inclusion',until);self.continuity()
            self.result.update(status='LIVE_PAYMENT_CAPTURE_PASS_SCAN_NOT_RUN',tx_id_hex=tx,verified_height=self.context['height'],amount_context='PASS_FINITE_FIELDS')
            new(self.directory/'privacy-live.json',encoded(self.result));return self.result
        except BaseException:
            self.result['status']='FAIL_RETAINED_PRIVATE'
            new(self.directory/'privacy-live-failure.json',encoded(self.result));raise
    def after_stopped(self,replay):
        self.continuity(False)
        need(replay.get('status')=='PASS'and replay.get('validators')==4
            and replay.get('verified',{}).get('status')=='VERIFIED_SIGNED_FULL_REPLAY'
            and replay['height']>=self.result['verified_height'],'PRIVACY_SIGNED_REPLAY_JOIN')
        self.result['daemon_surfaces']=daemon_surfaces(self.run,self.items)
        self.result['client_surfaces']=client_surfaces(self.children,self.runtime)
        self.result['stages']['full_signed_replay']=replay
        self.result['status']='NATIVE_CAPTURE_PASS_SUPPLEMENTAL_SCAN_NOT_RUN'
        new(self.directory/'privacy-native.json',encoded(self.result));return self.result
    def close(self,deadline):
        primary=None
        for item in self.children:
            if item['record'].get('reaped'):continue
            try:self.S.send_signal(item,signal.SIGTERM);self.S.reap(item,deadline/NS)
            except BaseException as error:
                if primary is None:primary=error
        if primary is not None:raise primary

def daemon_surfaces(run,items):
    need(len(items)==8 and {(v['native_record']['operator'],v['native_record']['kind'])for v in items}
        =={(f'v{i:03}',k)for i in range(4)for k in('node','engine')},'PRIVACY_AUTHENTICATED_N8_DAEMONS')
    rows=[]
    for item in items:
        record=item['record'];native=item['native_record']
        need(record.get('reaped')is True and record.get('identity_absent')is True and record.get('exit_code')==0,'PRIVACY_DAEMON_NOT_CLOSED')
        for stream in('stdout','stderr'):
            fd=item[stream];path=Path(fd.name);meta=os.fstat(fd.fileno())
            need(path.parent==run.path/'logs'and os.path.samestat(meta,path.lstat())
                and path.name.endswith('-'+native['operator']+'-'+native['kind']+'.'+stream)
                and (stream!='stdout'or meta.st_size>0),'PRIVACY_ACTUAL_DAEMON_STREAM_IDENTITY')
            if stream=='stdout':need(str(path.relative_to(run.path))==native['log'],'PRIVACY_NATIVE_RECORD_LOG_JOIN')
            rows.append({'source':ref(path,empty=stream=='stderr'),'class':native['kind']+'_'+stream,
                'bytes':meta.st_size,'label':native['operator']+'-'+native['kind']+'.'+stream,
                'empty_observed':meta.st_size==0})
    need(len({r['source']['path']for r in rows})==16,'PRIVACY_STREAM_CENSUS');return rows

def client_surfaces(children,runtime):
    rows=[]
    for index,item in enumerate(children):
        need(item['record'].get('reaped')is True and item['record'].get('identity_absent')is True,'PRIVACY_CLIENT_NOT_CLOSED')
        for stream in('stdout','stderr'):
            path=Path(item[stream].name);meta=os.fstat(item[stream].fileno());need(os.path.samestat(meta,path.lstat()),'PRIVACY_CLIENT_STREAM_CHANGED')
            target=runtime/f'client-{index:03}-{stream}.capture';new(target,read(path,64*1024**2,empty=True))
            rows.append({'source':ref(target,empty=True),'class':'wallet_output','bytes':meta.st_size,'empty_observed':meta.st_size==0})
    need(any(r['bytes']>0 for r in rows),'PRIVACY_WALLET_OUTPUT_MISSING');return rows

def prepare_native(**components):return NativePrivacySession(**components)

def main():
    need(len(sys.argv)==3 and sys.argv[1]in('--api-probe','--helper-exec'),'PRIVACY_FIXED_ENTRY')
    try:
        job=parse(read(Path(sys.argv[2])))
        if sys.argv[1]=='--api-probe':probe(job)
        else:helper_exec(job)
    except (Failure,OSError,ValueError,KeyError,TypeError):
        print('PRIVACY_FIXED_STAGE_FAILED',file=sys.stderr);return 1
    return 0
if __name__=='__main__':raise SystemExit(main())
