#!/usr/bin/env python3
"""One fresh guarded S07-H01 terminal fixture; audit retained history while stopped."""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

CHECKOUT=Path(__file__).resolve().parents[1]
ROOT=None  # Explicit fresh selection; never resume or overwrite a retained run.
_spec=importlib.util.spec_from_file_location('s07_p3_reuse',CHECKOUT/'scripts/dpos-s07-p3.py')
base=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(base)
need,read,save,put,digest,encoded,rpc=base.need,base.read,base.save,base.put,base.digest,base.encoded,base.rpc
MAX_HEIGHT=64


def preflight(args,artifacts):
    need(not ROOT.exists(),'FRESH_ROOT_REQUIRED_NO_AUTOMATIC_RETRY')
    store=artifacts.Store(create=False);build_id,build=store.select(args.artifact_build)
    need(set(build['roles'])=={'engine','guard','helper','app','fixture','guard_fixture','driver','base_driver','artifact_helper','lab_driver'},'EXACT_TERMINAL_ROLES')
    revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=CHECKOUT,text=True).strip()
    provenance=build['provenance']
    need(provenance['source_revision']==revision and provenance['source_dirty'] is False and provenance['boundary']=='S07-H01','COMMITTED_TERMINAL_SOURCE_REQUIRED')
    need(not subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=CHECKOUT),'COMMITTED_SOURCE_REQUIRED')
    for role,path in [('driver',Path(__file__)),('base_driver',CHECKOUT/'scripts/dpos-s07-p3.py'),('artifact_helper',CHECKOUT/'scripts/cec_artifacts.py'),('lab_driver',CHECKOUT/'scripts/cec-lab')]:
        need(digest(path)==build['roles'][role]['sha256'],'SOURCE_ROLE_BINDING')
    lock=read(CHECKOUT/'artifacts/abci-engine-lock.json')
    need(build['roles']['engine']['sha256']==lock['engine']['binary_sha256'] and provenance['engine_commit']==lock['engine']['commit'],'PINNED_NATIVE_ENGINE')
    observer=read(CHECKOUT/'artifacts/abci-observer-s07-evidence-lock.json')
    need(build['roles']['helper']['sha256']==observer['binary_sha256'],'PINNED_TERMINAL_OBSERVER')
    ports=[];held=[]
    try:
        for _ in range(12):
            stream=socket.socket();stream.bind(('127.0.0.1',0));held.append(stream);ports.append(stream.getsockname()[1])
    finally:
        for stream in held:stream.close()
    return store,build,{'schema':'cec-s07-h01-native-preflight-v1','artifact_build':build_id,'source_revision':revision,'controller_sha256':digest(Path(__file__)),'root':str(ROOT),'max_finalized_height':MAX_HEIGHT,'native_service_seconds':900,'cleanup_seconds':60,'resources':{'engines':4,'apps':4,'GOMAXPROCS':2,'RAYON_NUM_THREADS':2,'writer_journal_bytes':64*1024*1024*1024},'ports':ports,'native_started':False,'qualification_scope':'one-fresh-all-offender-LCA;terminal-commit-and-halt;closed-financial-admission;no-recovery-or-post-compromise-resilience'}


def terminal_event(result):
    matches=[event for event in result.get('finalize_block_events',[]) if event['type']=='cec.terminal']
    need(len(matches)==1,'EXACT_TERMINAL_EVENT')
    attributes=matches[0]['attributes']
    need(len(attributes)==len({a['key'] for a in attributes}),'UNIQUE_TERMINAL_ATTRIBUTES')
    return {a['key']:a['value'] for a in attributes}


def execute(args,store,build,before,lab):
    review=read(args.review)
    need(all(review.get(k)==before[k] for k in ('artifact_build','source_revision','controller_sha256','qualification_scope','root')) and review.get('focused_checks')==review.get('independent_review')=='PASS','REVIEWED_EXACT_BUILD_REQUIRED')
    ROOT.mkdir(mode=0o700,parents=True);(ROOT/'bin').mkdir(mode=0o700)
    save(ROOT/'preflight.json',before)
    binaries={role:store.materialize(row['sha256'],ROOT/'bin'/role,row['bytes']) for role,row in build['roles'].items()}
    env={**os.environ,'CEC_S07_NATIVE_ROOT':str(ROOT),'CEC_S07_H01_ROOT':str(ROOT),'CEC_S07_OBSERVER':str(binaries['helper']),'GOMAXPROCS':'2','RAYON_NUM_THREADS':'2'}
    owned=base.Owned(ROOT,env);started=time.monotonic();deadline=started+900
    app=[binaries['app'],'--exact','s07_terminal_tests::s07_terminal_phase','--ignored','--nocapture','--test-threads=1']
    try:
        nodes=[]
        run_id=os.urandom(16).hex()
        for index in range(4):
            directory=ROOT/f'v{index}';directory.mkdir(mode=0o700)
            owned.finite(f'provision-{index}',[binaries['guard'],'provision','--home',directory/'engine','--guard-dir',directory/'guard'],30)
            identity=read(ROOT/f'provision-{index}.stdout')
            retained={p:digest(directory/p) for p in ('engine/config/priv_validator_key.json','engine/data/priv_validator_state.json','engine/config/node_key.json','guard/journal.bin')}
            owned.finite(f'initialize-engine-{index}',[binaries['engine'],'init','--home',directory/'engine'],30)
            need(all(digest(directory/p)==sha for p,sha in retained.items()),'PROVISIONED_KEYS_AND_HISTORY_RETAINED')
            template=read(directory/'engine/config/genesis.json');key=template['validators'][0]['pub_key'];ports=before['ports'][index*3:index*3+3]
            public=base64.b64decode(key['value'],validate=True).hex()
            node_id=subprocess.check_output([binaries['engine'],'show-node-id','--home',directory/'engine'],text=True,env=env).strip()
            need(identity['schema']=='cec-native-guard-provision-v0' and identity['public_key_hex']==public and identity['node_id']==node_id,'FRESH_GUARD_IDENTITY_MATCH')
            nodes.append({'index':index,'rpc':f'http://127.0.0.1:{ports[1]}','abci':f'127.0.0.1:{ports[0]}','p2p':f'127.0.0.1:{ports[2]}','node_id':node_id,'public_key_hex':public,'pub_key':key})
        save(ROOT/'network.json',{'schema':'cec-s07-h01-loopback-v1','run_id':run_id,'nodes':nodes})
        owned.finite('initialize-application',app,300,{'CEC_S07_NATIVE_PHASE':'init'})
        public=read(ROOT/'public.json');powers={p['consensus_hex']:p['power'] for p in public['powers']}
        genesis=read(ROOT/'v0/engine/config/genesis.json')
        genesis.update(chain_id=public['chain_id'],initial_height='1',app_hash=public['app_hash_hex'].upper(),app_state=public['app_state'])
        genesis['genesis_time']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
        genesis['validators']=[{'address':hashlib.sha256(bytes.fromhex(n['public_key_hex'])).digest()[:20].hex().upper(),'pub_key':n['pub_key'],'power':str(powers[n['public_key_hex']]),'name':f'v{n["index"]}'} for n in nodes]
        genesis['consensus_params']['block'].update(max_bytes='2097152',max_gas='-1')
        genesis['consensus_params']['evidence'].update(max_age_duration=str(6*86400*10**9),max_age_num_blocks='4096',max_bytes='8192')
        genesis['consensus_params'].setdefault('version',{})['app']='0'
        genesis['consensus_params'].setdefault('abci',{})['vote_extensions_enable_height']='0'
        save(ROOT/'engine-genesis.json',genesis)
        genesis_sha=digest(ROOT/'engine-genesis.json')
        def guard_command(command,index):
            return [binaries['guard'],command,'--home',ROOT/f'v{index}/engine','--guard-dir',ROOT/f'v{index}/guard','--run-id',run_id,'--cec-config-hash',public['config_hash_hex'],'--genesis-sha256',genesis_sha]
        for node in nodes:
            index=node['index'];directory=ROOT/f'v{index}/engine/config'
            (directory/'genesis.json').write_bytes(encoded(genesis))
            peers=','.join(f'{p["node_id"]}@{p["p2p"]}' for p in nodes if p!=node)
            changes={('', 'proxy_app'):json.dumps('tcp://'+node['abci']),('', 'moniker'):json.dumps('h01-'+str(index)),('', 'log_level'):'"info"',('','priv_validator_laddr'):'""',('rpc','laddr'):json.dumps(node['rpc'].replace('http://','tcp://')),('rpc','grpc_laddr'):'""',('rpc','pprof_laddr'):'""',('rpc','unsafe'):'false',('rpc','cors_allowed_origins'):'[]',('p2p','laddr'):json.dumps('tcp://'+node['p2p']),('p2p','external_address'):'""',('p2p','seeds'):'""',('p2p','persistent_peers'):json.dumps(peers),('p2p','pex'):'false',('p2p','addr_book_strict'):'false',('p2p','allow_duplicate_ip'):'true',('p2p','max_num_inbound_peers'):'3',('p2p','max_num_outbound_peers'):'3',('consensus','create_empty_blocks'):'true',('consensus','create_empty_blocks_interval'):'"1000ms"',('consensus','timeout_commit'):'"1000ms"',('consensus','skip_timeout_commit'):'false',('instrumentation','prometheus'):'false',('instrumentation','prometheus_listen_addr'):'"127.0.0.1:0"'}
            path=directory/'config.toml';path.write_text(lab.configure(path.read_text(),changes));os.chmod(path,0o600)
            owned.finite(f'genesis-pop-{index}',[binaries['guard'],'genesis-pop','--home',ROOT/f'v{index}/engine','--guard-dir',ROOT/f'v{index}/guard','--input',ROOT/f'genesis-pop-request-{index}.json'],30)
            pop=read(ROOT/f'genesis-pop-{index}.stdout');expected=read(ROOT/f'genesis-pop-expected-{index}.json')
            need(pop['schema']=='cec-s07-h01-genesis-pop-result-v1' and all(pop[k]==expected[k] for k in ('public_key_hex','signature_hex')),'RETAINED_EXACT_GENESIS_POSSESSION')
            owned.finite(f'bind-{index}',guard_command('bind',index),30)
            owned.spawn(f'app-{index}',app,{'CEC_S07_NATIVE_PHASE':'serve','CEC_S07_NODE':str(index)})
        time.sleep(1)
        for node in nodes:owned.spawn(f'engine-{node["index"]}',guard_command('start',node['index']))
        def heights():
            owned.healthy();answer=[]
            for node in nodes:
                try:_,status=rpc(node,'/status');height=int(status['sync_info']['latest_block_height'])
                except (OSError,ValueError,KeyError):height=0
                need(height<=MAX_HEIGHT,'NATIVE_HEIGHT_BOUND');answer.append(height)
            return answer
        # The native evidence pool reads canonical commit 2 from block 3,
        # not RPC's seen-commit fallback. This authenticates prior evidence
        # history; the eventual terminal H still needs no H+1.
        while min(heights())<3:
            need(time.monotonic()<deadline,'NATIVE_STARTUP_BUDGET');time.sleep(.25)
        rejected,admission=rpc(nodes[0],'/broadcast_tx_sync?tx=0x01')
        put(ROOT/'financial-admission-refusal.json',rejected)
        need(int(admission['code'])!=0,'FINANCIAL_ADMISSION_MUST_REFUSE')
        owned.finite('one-all-offender-LCA',[binaries['fixture'],'-test.run','^TestS07H01NativeAllOffenders$','-test.v=true','-test.timeout=30s'],45)
        h=None;scanned=1
        while h is None:
            tip=min(heights())
            for height in range(scanned+1,tip+1):
                _,block=rpc(nodes[0],f'/block?height={height}')
                if block['block']['evidence']['evidence']:
                    need(len(block['block']['evidence']['evidence'])==1,'ONE_ATOMIC_EVIDENCE_ITEM');h=height;break
                scanned=height
            need(time.monotonic()<deadline,'TERMINAL_COMMIT_BUDGET');time.sleep(.1)
        while min(heights())<h:
            need(time.monotonic()<deadline,'ALL_ORIGINAL_NODES_COMMIT_H');time.sleep(.1)
        need(heights()==[h]*4,'NO_POST_TERMINAL_ENGINE_HEIGHT')
        (ROOT/'history').mkdir(mode=0o700)
        common_cut=None
        for node in nodes:
            index=node['index'];directory=ROOT/f'history/v{index}';directory.mkdir(mode=0o700)
            # Pinned Comet advances its round state only after app Commit and
            # engine Save. Blockstore /status height alone precedes both.
            while True:
                owned.healthy();need(time.monotonic()<deadline,'TERMINAL_PERSISTENCE_BUDGET')
                _,consensus=rpc(node,'/consensus_state')
                round_height=int(consensus['round_state']['height/round/step'].split('/',1)[0])
                need(round_height<=h+1,'NO_POST_H_CONSENSUS_PROGRESS')
                if round_height==h+1:break
                time.sleep(.1)
            raw,block=rpc(node,f'/block?height={h}');put(directory/f'block-{h}.json',raw)
            raw,_=rpc(node,f'/commit?height={h}');put(directory/f'commit-{h}.json',raw)
            raw,result=rpc(node,f'/block_results?height={h}');put(directory/f'block_results-{h}.json',raw)
            event=terminal_event(result)
            need(not result.get('validator_updates'),'NO_INVALID_DELETE_ALL_UPDATE')
            need(event['reason']=='HALTED_NO_ELIGIBLE_VALIDATORS' and int(event['height'])==h and event['block_hash']==block['block_id']['hash'].lower() and event['context']==public['config_hash_hex'],'EXACT_TERMINAL_EVENT_CONTEXT')
            raw,query=rpc(node,'/abci_query?path=%22/cec/state%22')
            response=query['response'];need(int(response.get('code',0))==0,'COMMITTED_STATE_QUERY')
            state=json.loads(base64.b64decode(response['value'],validate=True))
            need(int(response['height'])==state['height']==h and state['state_hash']==event['app_hash'] and state['config_hash']==event['context'] and state['terminal']=={'height':h,'block_hash':event['block_hash'],'reason':event['reason']},'COMMITTED_TERMINAL_APPLICATION')
            put(ROOT/f'committed-observation-v{index}.json',raw)
            # Export prior signed history once, from stopped native databases.
            # These live observations guide collection; replay owns authority.
            cut={'H':h,'block_hash':event['block_hash'],'app_hash':event['app_hash'],'context':event['context']}
            if common_cut is None:common_cut=cut
            else:need(cut==common_cut,'ALL_TERMINAL_EVENTS_AGREE')
        save(ROOT/'cut.json',common_cut)
        need(heights()==[h]*4,'NO_POST_H_ENGINE_PROGRESS')
        stopped=owned.stop();save(ROOT/'stopped.json',stopped)
        need(all(row['exit_code'] is not None for row in stopped),'OWNED_CHILDREN_STOPPED')
        native_seconds=time.monotonic()-started
        export_started=time.monotonic()
        owned.finite('stopped-terminal-export',[binaries['fixture'],'-test.run','^TestS07H01NativeStoppedExport$','-test.v=true','-test.timeout=60s'],90)
        export_seconds=time.monotonic()-export_started
        guard_started=time.monotonic()
        owned.finite('stopped-guard-audit',[binaries['guard_fixture'],'-test.run','^TestS07H01StoppedGuardAudit$','-test.v=true','-test.timeout=60s'],90)
        guard_seconds=time.monotonic()-guard_started
        replay_started=time.monotonic()
        owned.finite('stopped-terminal-replay',app,900,{'CEC_S07_NATIVE_PHASE':'replay'})
        replay_seconds=time.monotonic()-replay_started
        replays=[read(ROOT/f'terminal-replay-v{index}.json') for index in range(4)]
        need(all(r['derived_state_hash_hex']==replays[0]['derived_state_hash_hex'] for r in replays),'ALL_DERIVED_TERMINAL_STATES_AGREE')
        need(replays[0]['derived_state_hash_hex']==common_cut['app_hash'],'DERIVED_TERMINAL_MATCHES_EXECUTED_RESULT')
        result={'schema':'cec-s07-h01-native-result-v1','status':'PASS','H':h,'last_ordinary_height':h-1,'terminal_block_hash_hex':common_cut['block_hash'],'derived_state_hash_hex':replays[0]['derived_state_hash_hex'],'artifact_build':before['artifact_build'],'native_startup_collection_cleanup_seconds':native_seconds,'stopped_export_seconds':export_seconds,'stopped_guard_audit_seconds':guard_seconds,'stopped_replay_seconds':replay_seconds,'elapsed_seconds':time.monotonic()-started,'financial_admission':'CLOSED','providers_started':0,'owner_services_started':0,'native_restart_performed':False,'stopped':True,'qualification_scope':before['qualification_scope']}
        save(ROOT/'result.json',result);return result
    finally:save(ROOT/'cleanup.json',{'processes':owned.stop(),'elapsed_seconds':time.monotonic()-started})


def main():
    global ROOT
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('command',choices=['preflight','run']);parser.add_argument('--artifact-build',required=True);parser.add_argument('--review',type=Path);parser.add_argument('--run-name',required=True,help='explicit fresh h01-run-NN directory');args=parser.parse_args()
    need(re.fullmatch(r'h01-run-[0-9]{2}',args.run_name) is not None,'BOUNDED_FRESH_RUN_NAME')
    ROOT=CHECKOUT/'.local/CEC-DPoS/S07-P3'/args.run_name
    os.umask(0o077);os.environ['CEC_LAB_REPOSITORY']=str(CHECKOUT)
    def interrupted(signum,frame):raise InterruptedError('OWNED_TERMINAL_CONTROLLER_INTERRUPTED')
    signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
    artifacts=base.module('h01_artifacts',CHECKOUT/'scripts/cec_artifacts.py')
    store,build,before=preflight(args,artifacts)
    if args.command=='preflight':result=before
    else:
        need(args.review is not None,'REVIEW_REQUIRED');lab=base.module('h01_lab',CHECKOUT/'scripts/cec-lab');result=execute(args,store,build,before,lab)
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':main()
