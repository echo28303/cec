#!/usr/bin/env python3
"""Fresh API baseline only: one enclosing service owns start/verify/report/stop."""
import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import re
import stat

ROOT=Path('/media/echo/WD4TB1/privacy_coin/cec')
RUN=ROOT/'.local/runs/ironwood-n4-api-ordinary-02'
DRIVER_SHA='e85598e6d068c0de0758925863594b0c381badb94f25a8a1186e3eb127c0dd04'

def need(ok,code):
    if not ok:raise ValueError(code)

def unique_pairs(items):
    result={}
    for key,value in items:
        need(key not in result,'DUPLICATE_JSON_KEY')
        result[key]=value
    return result

def file_identity(info):
    return tuple(getattr(info,key) for key in ['st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns'])

def bounded_public_json(path,bound):
    need(path.resolve(strict=True)==path,'EVIDENCE_CANONICAL_PATH')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid()
             and before.st_nlink==1 and 0<before.st_size<=bound,'EVIDENCE_FILE_BOUND')
        with os.fdopen(fd,'rb',closefd=False) as source:data=source.read(bound+1)
        after=os.fstat(fd)
        need(file_identity(before)==file_identity(after) and len(data)==before.st_size,'EVIDENCE_CHANGED')
        need(file_identity(path.stat())==file_identity(after) and path.resolve(strict=True)==path,'EVIDENCE_REPLACED')
    finally:os.close(fd)
    return json.loads(data,object_pairs_hook=unique_pairs),hashlib.sha256(data).hexdigest(),len(data)

def verified_empty_history(run_path,verified):
    """Classify transaction emptiness only after the frozen native replay succeeds.

    Genesis dummy nullifiers legitimately populate ledger.spends. spent_count is
    descriptive, never an empty-history predicate. Native replay authenticates
    the saved blocks; this routine joins that exact evidence and reads tx arrays.
    """
    need(type(verified) is dict and verified.get('status')=='PASS'
         and type(verified.get('height')) is int and 1<=verified['height']<=512
         and type(verified.get('validators')) is int and verified['validators']==4,'SIGNED_EMPTY_BASELINE')
    height=verified['height'];summary=verified.get('verified')
    need(type(summary) is dict and summary.get('status')=='VERIFIED_SIGNED_FULL_REPLAY'
         and type(summary.get('height')) is int and summary['height']==height
         and type(summary.get('verified_blocks')) is int and summary['verified_blocks']==height
         and summary.get('burned_atomic')=='0','NATIVE_EMPTY_HISTORY_CONTEXT')
    need(type(summary.get('spent_count')) is int and summary['spent_count']>=0,'NATIVE_SPENT_COUNT_SHAPE')
    relative=verified.get('evidence')
    need(type(relative) is str and re.fullmatch(r'evidence/verify-[0-9]{8}T[0-9]{6}-[0-9a-f]{8}',relative) is not None,'VERIFIED_EVIDENCE_PATH')
    need(run_path.is_absolute() and run_path.resolve(strict=True)==run_path,'RUN_CANONICAL_PATH')
    directory=run_path/relative
    need(directory.resolve(strict=True)==directory and directory.is_dir()
         and directory.stat().st_uid==os.getuid(),'VERIFIED_EVIDENCE_DIRECTORY')
    saved,result_hash,total=bounded_public_json(directory/'result.json',4*1024*1024)
    need(saved==verified,'VERIFIED_RESULT_JOIN')
    files=[]
    for validator in range(4):
        operator='v'+str(validator).zfill(3)
        for current in range(1,height+1):
            name=f'{operator}/block-{current}.json'
            block,digest,size=bounded_public_json(directory/name,16*1024*1024)
            total+=size;need(total<=256*1024*1024,'EMPTY_HISTORY_TOTAL_BOUND')
            cursor=block
            for field in ['result','block','data','txs']:
                need(type(cursor) is dict and field in cursor,'RPC_BLOCK_TXS_SHAPE')
                cursor=cursor[field]
            need(cursor is None or (type(cursor) is list and len(cursor)==0),'ORDINARY_TRANSACTION_PRESENT')
            files.append({'path':name,'sha256':digest,'bytes':size})
    return {'schema':'cec-api-authenticated-empty-history-v1','status':'EMPTY_TRANSACTIONS_AFTER_NATIVE_REPLAY',
            'verified_evidence':relative,'verified_result_sha256':result_hash,
            'height':height,'validators':4,'block_files_checked':len(files),
            'spent_count_descriptive_only':summary['spent_count'],'burned_atomic':'0',
            'files':files}

def perform(lab,run):
    result={'schema':'cec-api-empty-bootstrap-result-v2','status':'RUNNING','run_id':run.manifest['run_id']}
    started_owned=False
    try:
        with run.lock():need(all(not run.check_process(p) for p in run.processes()),'RUN_MUST_START_STOPPED')
        started_owned=True
        ready=run.start()
        need(ready['ready'] and len(ready['nodes'])==4,'FOUR_READY_NODES')
        need(all(type(n['health']) is dict and type(n['health'].get('version_hashes')) is dict for n in ready['nodes']),'LIVE_VERSION_HASHES')
        verified=run.verify()
        history=verified_empty_history(run.path,verified)
        # report() copies last-verify and samples ready health. It must precede stop().
        exported=lab.report(run,None)
        need(exported['status']=='EXPORTED' and exported['private_key_scan']=='PASS','BASELINE_REPORT')
        result.update({'status':'BOOTSTRAPPED_EMPTY_SIGNED_HISTORY','baseline_history_height':verified['height'],
                       'baseline_tx_ids':[], 'public_report':exported['output'],
                       'empty_history':history,
                       'limits':['Signed empty transaction set remains independently checked by offline preparer and API native preflight.','No API matrix, payment or A4 acceptance is claimed.']})
    except Exception as error:
        result['status']='FAILED';result['error']=str(error) if type(error) is ValueError else type(error).__name__
    finally:
        try:
            if started_owned:
                stopped=run.stop()
                need(stopped['status']=='STOPPED' and all(not run.check_process(p) for p in run.processes()),'OWNED_STOPPED')
                result['stop_status']='STOPPED'
            else:
                result['stop_status']='NOT_STARTED_BY_THIS_CONTROLLER'
        except Exception as error:
            result['status']='FAILED';result['cleanup_error']=type(error).__name__
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument('--manifest-sha256',required=True);p.add_argument('--self-sha256',required=True);a=p.parse_args()
    need(hashlib.sha256(Path(__file__).read_bytes()).hexdigest()==a.self_sha256,'SELF_PIN')
    group=Path('/proc/self/cgroup').read_text().strip();need(group.startswith('0::/') and '\n' not in group,'CGROUP')
    cg=Path('/sys/fs/cgroup')/group[4:]
    need(all((cg/n).read_text().strip()=='0' for n in ['memory.swap.max','memory.swap.current','memory.swap.peak']),'ZERO_SWAP')
    need(RUN.resolve(strict=True)==RUN and RUN.stat().st_uid==os.getuid() and RUN.stat().st_mode&0o077==0,'FRESH_RUN_PATH')
    need(hashlib.sha256((RUN/'manifest.json').read_bytes()).hexdigest()==a.manifest_sha256,'MANIFEST_PIN')
    path=RUN/'bin/cec-lab-driver.py';need(path.resolve(strict=True)==path and hashlib.sha256(path.read_bytes()).hexdigest()==DRIVER_SHA,'DRIVER_PIN')
    os.environ['CEC_LAB_REPOSITORY']=str(ROOT)
    loader=importlib.machinery.SourceFileLoader('frozen_api_bootstrap_lab',str(path))
    s=importlib.util.spec_from_loader(loader.name,loader);lab=importlib.util.module_from_spec(s);loader.exec_module(lab)
    run=lab.Run(RUN);need(run.manifest_hash==a.manifest_sha256 and run.manifest['mode']=='cec' and len(run.manifest['validators'])==4,'RUN_CONTEXT')
    need(run.manifest['resources']['checkpoint_interval_ms']==10000,'FROZEN_BOOTSTRAP_INTERVAL')
    output=RUN/'evidence/api-bootstrap-lifecycle';lab.new_directory(output)
    def interrupted(_signum,_frame):raise ValueError('BOOTSTRAP_INTERRUPTED')
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    result=perform(lab,run)
    result['manifest_sha256']=a.manifest_sha256;result['producer_sha256']=a.self_sha256
    lab.write_new(output/'RESULT.json',lab.encoded(result))
    print(json.dumps(result,sort_keys=True))
    return 0 if result['status']=='BOOTSTRAPPED_EMPTY_SIGNED_HISTORY' else 1

if __name__=='__main__':raise SystemExit(main())
