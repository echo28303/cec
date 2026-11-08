#!/usr/bin/env python3
"""One fresh four-validator Comet evidence-only lane; no owner/provider services."""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
import urllib.request

CHECKOUT=Path(__file__).resolve().parents[1]
ROOT=CHECKOUT/'.local/CEC-DPoS/S07-P3/run-01'
MAX_HEIGHT=64
OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}))

def need(value, code):
    if not value: raise ValueError(code)
def encoded(value): return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def put(path,raw):
    with Path(path).open('xb') as out:
        os.chmod(path,0o600);out.write(raw);out.flush();os.fsync(out.fileno())
def save(path,value):put(path,encoded(value))
def read(path):
    path=Path(path);need(path.is_file() and not path.is_symlink() and path.stat().st_size<=8*1024*1024,'BOUNDED_INPUT')
    return json.loads(path.read_bytes())
def digest(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def module(name,path):
    sys.path.insert(0,str(CHECKOUT/'scripts'));loader=importlib.machinery.SourceFileLoader(name,str(path));spec=importlib.util.spec_from_loader(name,loader);value=importlib.util.module_from_spec(spec);sys.modules[name]=value;loader.exec_module(value);return value

def rpc(node,path):
    with OPENER.open(node['rpc']+path,timeout=5) as response:raw=response.read(4*1024*1024+1)
    need(0<len(raw)<=4*1024*1024,'BOUNDED_RPC');value=json.loads(raw);need('error' not in value and 'result' in value,'RPC_RESULT');return raw,value['result']

def update_key(update):
    # Pinned Comet ABCI protobuf JSON differs from validator/genesis key JSON.
    # Decode once and compare key bytes; omitted protobuf power means zero.
    key=update['pub_key']['Sum']
    need(key['type']=='tendermint.crypto.PublicKey_Ed25519','UPDATE_KEY_TYPE')
    raw=base64.b64decode(key['value']['ed25519'],validate=True)
    need(len(raw)==32,'UPDATE_KEY_LENGTH')
    return raw

def preflight(args,artifacts):
    need(not ROOT.exists(),'FRESH_ROOT_REQUIRED_NO_AUTOMATIC_RETRY')
    store=artifacts.Store(create=False);build_id,build=store.select(args.artifact_build)
    required={'engine','helper','app','fixture','driver','artifact_helper','lab_driver'}
    need(set(build['roles'])==required,'EXACT_NATIVE_TEST_ROLES')
    revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=CHECKOUT,text=True).strip()
    need(build['provenance']['source_revision']==revision and build['provenance']['source_dirty'] is False,'COMMITTED_SOURCE_MATCHED_BUILD')
    need(not subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=CHECKOUT),'COMMITTED_SOURCE_REQUIRED')
    for role,path in [('driver',Path(__file__)),('artifact_helper',CHECKOUT/'scripts/cec_artifacts.py'),('lab_driver',CHECKOUT/'scripts/cec-lab')]:need(digest(path)==build['roles'][role]['sha256'],'SOURCE_ROLE_BINDING')
    lock=read(CHECKOUT/'artifacts/abci-engine-lock.json');need(build['roles']['engine']['sha256']==lock['engine']['binary_sha256'],'PINNED_ENGINE')
    helper_lock=read(CHECKOUT/'artifacts/abci-observer-s07-evidence-lock.json');need(build['roles']['helper']['sha256']==helper_lock['binary_sha256'],'PINNED_S07_OBSERVER')
    ports=[];held=[]
    try:
        for _ in range(12):
            s=socket.socket();s.bind(('127.0.0.1',0));held.append(s);ports.append(s.getsockname()[1])
    finally:
        for s in held:s.close()
    return store,build,{'schema':'cec-s07-p3-native-preflight-v1','artifact_build':build_id,'source_revision':revision,'controller_sha256':digest(Path(__file__)),'root':str(ROOT),'max_finalized_height':MAX_HEIGHT,'native_service_seconds':900,'cleanup_seconds':60,'resources':{'engines':4,'apps':4,'GOMAXPROCS':2,'RAYON_NUM_THREADS':2,'writer_journal_bytes':64*1024*1024*1024},'ports':ports,'native_started':False,'qualification_scope':'single-fresh-DV;four-to-three;financial-admission-closed;no-empty-set-or-zero-value-move-qualification'}

class Owned:
    def __init__(self,root,env):self.root=root;self.env=env;self.children=[];self.records=[]
    def spawn(self,label,argv,extra=None):
        out=(self.root/(label+'.stdout')).open('xb');err=(self.root/(label+'.stderr')).open('xb')
        try:p=subprocess.Popen(list(map(str,argv)),cwd=CHECKOUT,env={**self.env,**(extra or {})},stdout=out,stderr=err,start_new_session=True)
        finally:out.close();err.close()
        self.children.append((label,p));self.records.append({'label':label,'pid':p.pid,'argv':list(map(str,argv))});return p
    def finite(self,label,argv,seconds=120,extra=None):
        p=self.spawn(label,argv,extra);code=p.wait(timeout=seconds);need(code==0,'FINITE_COMMAND_FAILED_'+label)
    def healthy(self):
        need(all(p.poll() is None for label,p in self.children if label.startswith(('app-','engine-'))),'NATIVE_PROCESS_STOPPED')
    def stop(self):
        # Exact unreaped Popen handles own these isolated process groups.
        for label,p in reversed(self.children):
            if p.poll() is None:
                try:os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError:pass
        deadline=time.monotonic()+60
        for label,p in reversed(self.children):
            if p.poll() is None:
                try:p.wait(timeout=max(0.1,deadline-time.monotonic()))
                except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=10)
        return [{'label':label,'pid':p.pid,'exit_code':p.returncode} for label,p in self.children]

def execute(args,store,build,before,lab):
    review=read(args.review)
    need(all(review.get(k)==before[k] for k in ('artifact_build','source_revision','controller_sha256','qualification_scope')) and review.get('focused_checks')==review.get('independent_review')=='PASS','REVIEWED_EXACT_BUILD_REQUIRED')
    ROOT.mkdir(mode=0o700,parents=True);(ROOT/'bin').mkdir(mode=0o700);save(ROOT/'preflight.json',before)
    binaries={}
    for role,row in build['roles'].items():binaries[role]=store.materialize(row['sha256'],ROOT/'bin'/role,row['bytes'])
    env={**os.environ,'CEC_S07_NATIVE_ROOT':str(ROOT),'CEC_S07_OBSERVER':str(binaries['helper']),'GOMAXPROCS':'2','RAYON_NUM_THREADS':'2'}
    owned=Owned(ROOT,env);start=time.monotonic();deadline=start+900
    app_args=[binaries['app'],'--exact','s07_native_tests::s07_native_phase','--ignored','--nocapture','--test-threads=1']
    try:
        nodes=[]
        for i in range(4):
            directory=ROOT/f'v{i}';directory.mkdir(mode=0o700)
            owned.finite(f'initialize-engine-{i}',[binaries['engine'],'init','--home',directory/'engine'],30)
            template=read(directory/'engine/config/genesis.json');key=template['validators'][0]['pub_key'];ports=before['ports'][i*3:i*3+3]
            node_id=subprocess.check_output([binaries['engine'],'show-node-id','--home',directory/'engine'],text=True,env=env).strip()
            nodes.append({'index':i,'rpc':f'http://127.0.0.1:{ports[1]}','abci':f'127.0.0.1:{ports[0]}','p2p':f'127.0.0.1:{ports[2]}','node_id':node_id,'public_key_hex':base64.b64decode(key['value'],validate=True).hex(),'pub_key':key})
        save(ROOT/'network.json',{'schema':'cec-s07-p3-loopback-v1','nodes':nodes})
        owned.finite('initialize-application',app_args,300,{'CEC_S07_NATIVE_PHASE':'init'})
        public=read(ROOT/'public.json');offender_key=bytes.fromhex(public['offender_consensus_hex']);powers={p['consensus_hex']:p['power'] for p in public['powers']}
        genesis=read(ROOT/'v0/engine/config/genesis.json');genesis.update(chain_id=public['chain_id'],initial_height='1',app_hash=public['app_hash_hex'].upper(),app_state=public['app_state'])
        # Ordinary evidence/maturity clocks stay unchanged. Only epoch length is
        # the maintained five-block local profile selected by the compiled app.
        genesis['genesis_time']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
        genesis['validators']=[{'address':hashlib.sha256(bytes.fromhex(n['public_key_hex'])).digest()[:20].hex().upper(),'pub_key':n['pub_key'],'power':str(powers[n['public_key_hex']]),'name':f'v{n["index"]}'} for n in nodes]
        genesis['consensus_params']['block'].update(max_bytes='2097152',max_gas='-1')
        genesis['consensus_params']['evidence'].update(max_age_duration=str(6*86400*10**9),max_age_num_blocks='4096',max_bytes='8192')
        genesis['consensus_params'].setdefault('version',{})['app']='0';genesis['consensus_params'].setdefault('abci',{})['vote_extensions_enable_height']='0'
        save(ROOT/'engine-genesis.json',genesis)
        for n in nodes:
            directory=ROOT/f'v{n["index"]}/engine/config';(directory/'genesis.json').write_bytes(encoded(genesis))
            peers=','.join(f'{p["node_id"]}@{p["p2p"]}' for p in nodes if p!=n)
            changes={('', 'proxy_app'):json.dumps('tcp://'+n['abci']),('', 'moniker'):json.dumps('s07-'+str(n['index'])),('', 'log_level'):'"info"',('','priv_validator_laddr'):'""',('rpc','laddr'):json.dumps(n['rpc'].replace('http://','tcp://')),('rpc','grpc_laddr'):'""',('rpc','pprof_laddr'):'""',('rpc','unsafe'):'false',('rpc','cors_allowed_origins'):'[]',('p2p','laddr'):json.dumps('tcp://'+n['p2p']),('p2p','external_address'):'""',('p2p','seeds'):'""',('p2p','persistent_peers'):json.dumps(peers),('p2p','pex'):'false',('p2p','addr_book_strict'):'false',('p2p','allow_duplicate_ip'):'true',('p2p','max_num_inbound_peers'):'3',('p2p','max_num_outbound_peers'):'3',('consensus','create_empty_blocks'):'true',('consensus','create_empty_blocks_interval'):'"1000ms"',('consensus','timeout_commit'):'"1000ms"',('consensus','skip_timeout_commit'):'false',('instrumentation','prometheus'):'false',('instrumentation','prometheus_listen_addr'):'"127.0.0.1:0"'}
            path=directory/'config.toml';path.write_text(lab.configure(path.read_text(),changes));os.chmod(path,0o600)
            owned.spawn(f'app-{n["index"]}',app_args,{'CEC_S07_NATIVE_PHASE':'serve','CEC_S07_NODE':str(n['index'])})
        time.sleep(1)
        for n in nodes:owned.spawn(f'engine-{n["index"]}',[binaries['engine'],'start','--home',ROOT/f'v{n["index"]}/engine'])
        def heights():
            owned.healthy();answer=[]
            for n in nodes:
                try:_,status=rpc(n,'/status');height=int(status['sync_info']['latest_block_height'])
                except (OSError,ValueError,KeyError):height=0
                need(height<=MAX_HEIGHT,'NATIVE_HEIGHT_BOUND');answer.append(height)
            return answer
        while min(heights())<2:
            need(time.monotonic()<deadline,'NATIVE_STARTUP_BUDGET');time.sleep(.5)
        rejected, admission=rpc(nodes[0],'/broadcast_tx_sync?tx=0x01')
        put(ROOT/'financial-admission-refusal.json',rejected)
        need(int(admission['code'])!=0,'FINANCIAL_ADMISSION_MUST_REFUSE')
        owned.finite('one-duplicate-vote',[binaries['fixture'],'-test.run','^TestS07NativeDuplicateVote$','-test.v=true','-test.timeout=30s'],45)
        h=None
        scanned=1
        while h is None:
            tip=min(heights())
            for height in range(scanned+1,tip+1):
                _,block=rpc(nodes[0],f'/block?height={height}')
                if block['block']['evidence']['evidence']:
                    need(len(block['block']['evidence']['evidence'])==1,'ONE_EVIDENCE_ITEM');h=height;break
                scanned=height
            need(time.monotonic()<deadline,'EVIDENCE_INCLUSION_BUDGET');time.sleep(.25)
        f=h+5;need(f+1<MAX_HEIGHT,'SHORT_TRACE_FITS')
        while min(heights())<f+1:
            need(time.monotonic()<deadline,'TRANSITION_PROGRESS_BUDGET');time.sleep(.25)
        save(ROOT/'cut.json',{'H':h,'F':f,'F_plus_one':f+1})
        (ROOT/'history').mkdir(mode=0o700)
        for n in nodes:
            directory=ROOT/f'history/v{n["index"]}';directory.mkdir(mode=0o700)
            for height in range(1,f+2):
                for kind in ('block','commit','validators','block_results'):
                    raw,result=rpc(n,f'/{kind}?height={height}'+('&per_page=100' if kind=='validators' else ''));put(directory/f'{kind}-{height}.json',raw)
            _,at_h=rpc(n,f'/block_results?height={h}')
            need(any(update_key(u)==offender_key and int(u.get('power','0'))==0 for u in at_h.get('validator_updates',[])),'ACTUAL_ZERO_POWER_UPDATE_AT_H')
            for height in (h,h+1,h+2,h+3):
                _,vals=rpc(n,f'/validators?height={height}&per_page=100');keys={base64.b64decode(v['pub_key']['value'],validate=True) for v in vals['validators']}
                need((offender_key in keys)==(height<h+2),'ACTUAL_H_PLUS_TWO_EXCLUSION')
                if height in (h+2,h+3):
                    _,block=rpc(n,f'/block?height={height}')
                    need(len(block['block']['last_commit']['signatures'])==(4 if height==h+2 else 3),'ACTUAL_LAST_COMMIT_DUTY_H_PLUS_THREE')
        save(ROOT/'final-heights.json',heights())
        stopped=owned.stop();save(ROOT/'stopped.json',stopped)
        need(all(row['exit_code'] is not None for row in stopped),'OWNED_CHILDREN_STOPPED')
        owned.finite('stopped-native-tail-export',[binaries['fixture'],'-test.run','^TestS07NativeStoppedExport$','-test.v=true','-test.timeout=60s'],90)
        replay_started=time.monotonic()
        owned.finite('independent-replay',app_args,900,{'CEC_S07_NATIVE_PHASE':'replay'})
        replays=[read(ROOT/f'replay-v{i}.json') for i in range(4)];need(all(r==replays[0] for r in replays),'ALL_VALIDATOR_REPLAY_AGREEMENT')
        result={'schema':'cec-s07-p3-native-result-v1','status':'PASS','H':h,'F':f,'F_plus_one':f+1,'artifact_build':before['artifact_build'],'state_hash_hex':replays[0]['state_hash_hex'],'elapsed_seconds':time.monotonic()-start,'offline_replay_seconds':time.monotonic()-replay_started,'financial_admission':'CLOSED','providers_started':0,'owner_services_started':0,'restart_performed':False,'stopped':True,'qualification_scope':before['qualification_scope']}
        save(ROOT/'result.json',result);return result
    finally:
        save(ROOT/'cleanup.json',{'processes':owned.stop(),'elapsed_seconds':time.monotonic()-start})

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('command',choices=['preflight','run']);parser.add_argument('--artifact-build',required=True);parser.add_argument('--review',type=Path);args=parser.parse_args()
    os.umask(0o077);os.environ['CEC_LAB_REPOSITORY']=str(CHECKOUT)
    def interrupted(signum,frame):raise InterruptedError('OWNED_NATIVE_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    artifacts=module('s07_artifacts',CHECKOUT/'scripts/cec_artifacts.py');store,build,before=preflight(args,artifacts)
    if args.command=='preflight':result=before
    else:
        need(args.review is not None,'REVIEW_REQUIRED');lab=module('s07_lab',CHECKOUT/'scripts/cec-lab');result=execute(args,store,build,before,lab)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
