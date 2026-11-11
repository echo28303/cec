#!/usr/bin/env python3
"""One authorized F1 continuation of the original stopped S11 F2 instance."""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
from pathlib import Path
import socket
import signal
import time

CHECKOUT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('p4',CHECKOUT/'scripts/dpos-s11-local-service-entry.py')
p4=importlib.util.module_from_spec(spec);spec.loader.exec_module(p4)
base=p4.base
need,read,save,digest=base.need,base.read,base.save,base.digest
PROFILE=p4.s08.PROFILE
SELECTOR='cli::s11_retained_replay_tests::retained_phase'


def preflight(selection,root):
    artifacts=base.module('f1_artifacts',CHECKOUT/'scripts/cec_artifacts.py');store=artifacts.Store(create=False)
    build_id,build=store.select(selection)
    need(root==CHECKOUT/'.local/dpos-s11-p4/run-01','EXACT_RETAINED_INSTANCE')
    need(not (root/'s11-p4-f1-start.json').exists(),'F1_ALLOWANCE_ALREADY_USED')
    prov=build['provenance'];need(prov['boundary']=='S11-P4-F1' and prov['profile']==PROFILE,'EXACT_F1_ARTIFACT')
    need(prov['source_revision']==p4.s08.git('rev-parse','HEAD'),'SOURCE_BASE')
    for f,h in prov['input_source_sha256'].items():need(digest(CHECKOUT/f)==h,'SOURCE_BYTES_'+f)
    for role,name in [('helper','abci-observer-s08-operational-entry-lock.json'),('guard','engine-guard-s08-operational-entry-lock.json')]:
        need(build['roles'][role]['sha256']==read(CHECKOUT/'artifacts'/name)['binary_sha256'],'PINNED_'+role)
    selection=read(root/'selection.json')
    need([selection[k] for k in ['F','L','C','H']]==[2,2,3,4] and [c['L'] for c in selection['cuts']]==[2,2,2],'EXACT_ORIGINAL_CUT')
    need([p4.native_cut(root,i) for i in range(3)]==selection['cuts'],'UNCHANGED_PRIVATE_CUTS')
    for i in range(3):
        need(read(root/f'v{i}/engine/config/cec-native-authority.json')['height']==2,'RETAINED_PROJECTION_F2')
    # Original receipts/custody were snapshotted before edits. DB contents remain
    # unopened until the exclusive allowance record exists.
    entry=read(CHECKOUT/'.local/dpos-s11-p4-f1/entry.json')
    for f,record in entry['retained_files'].items():need(digest(root/f)==record['sha256'],'RETAINED_BYTES_'+f)
    network=read(root/'network.json')
    for n in network['nodes'][:3]:
        for address in [n['abci'],n['p2p'],n['rpc'].removeprefix('http://')]:
            host,port=address.split(':')
            with socket.socket() as sock:sock.bind((host,int(port)))
    return store,build_id,build


def execute(root,out,store,build_id,build,retained_allowance=None):
    need(out.is_absolute() and (out.exists() if retained_allowance else not out.exists()),'F1_OUTPUT')
    if not retained_allowance:out.mkdir(mode=0o700,parents=True)
    prefix=('public-receipt-corrected-' if (out/'receipt-corrected-result.json').exists() else 'receipt-corrected-') if retained_allowance else ''
    bindir=out/(prefix+'bin' if retained_allowance else 'bin');bindir.mkdir(mode=0o700)
    binaries={k:store.materialize(v['sha256'],bindir/k,v['bytes']) for k,v in build['roles'].items()}
    save(out/(prefix+'artifact-build.json'),{'build_id':build_id,'build':build})
    network,public=read(root/'network.json'),read(root/'public.json');nodes=network['nodes']
    cut=read(root/'selection.json');native_sha=digest(root/'engine-genesis.json')
    env={**os.environ,'CEC_S11_F1_ROOT':str(root),'CEC_S11_F1_OUTPUT':str(out),'CEC_S11_F1_HELPER':str(binaries['helper']),'GOMAXPROCS':'2','RAYON_NUM_THREADS':'2'}
    owned=base.Owned(out,env)
    result={'status':'FAIL','original_selection':cut,'allowance_seconds':300,'build_id':build_id}
    # One fixed marker belongs to this original instance, independent of output
    # path. Exclusive creation prevents a controller restart from renewing it.
    if retained_allowance:
        marker=read(root/'s11-p4-f1-start.json');need(marker==retained_allowance and marker['output']==str(out),'SAME_F1_ALLOWANCE')
        need(not (out/'native-attempt.json').exists(),'NO_SECOND_NATIVE_ATTEMPT')
        for record in out.glob('*result.json'):
            prior=read(record);need(not any(c['label'].startswith('engine-') for c in prior.get('commands',[])),'NO_SECOND_NATIVE_ATTEMPT')
        start,deadline=marker['started_monotonic'],marker['deadline_monotonic']
        need(time.monotonic()<deadline,'ORIGINAL_F1_DEADLINE')
        failed=out/'f2-history';need(not list(failed.iterdir()),'FAILED_CAPTURE_HAS_NO_CLOSURE')
        failed.rename(out/(prefix+'f2-history-failed'))
        save(out/(prefix+'receipt-correction.json'),{'original_start':marker,'build_id':build_id,'reason':'public receipt mode is not custody authority; source unchanged','remaining_seconds':deadline-time.monotonic()})
    else:
        start=time.monotonic();deadline=start+300
        save(root/'s11-p4-f1-start.json',{'schema':'cec-s11-p4-f1-start-v1','started_monotonic':start,'deadline_monotonic':deadline,'budget_seconds':300,'output':str(out),'build_id':build_id,'original_deadline_sha256':digest(root/'native-deadline.json')})
    def finite(label,cmd,extra=None):
        remaining=deadline-time.monotonic();need(remaining>0,'ABSOLUTE_F1_DEADLINE');owned.finite(prefix+label,cmd,remaining,extra)
    def spawn(label,cmd):
        need(time.monotonic()<deadline,'F1_DEADLINE_BEFORE_SPAWN')
        return owned.spawn(label,cmd)
    def phase(name):finite(name,[binaries['test'],'--exact',SELECTOR,'--ignored','--nocapture','--test-threads=1'],{'CEC_S11_F1_PHASE':name})
    def views():return [read(root/f'v{i}/engine/config/cec-native-authority.json') for i in range(3)]
    def capture(label,height):
        dest=out/label;dest.mkdir(mode=0o700)
        job={'schema':'cec-s11-stopped-history-job-v1','run':str(root),'run_id':network['run_id'],'config_hash':public['config_hash_hex'],'engine_genesis_sha256':native_sha,'capture_binary_sha256':digest(binaries['inspector']),'selection_sha256':digest(root/'selection.json'),'expected_height':height,'output_directory':str(dest),'slots':[{'index':i,'public_key_hex':nodes[i]['public_key_hex'],'provision_receipt_sha256':digest(root/f'provision-{i}.stdout'),'native_config_sha256':digest(root/f'v{i}/engine/config/config.toml')} for i in range(3)]}
        path=out/(prefix+label+'-job.json');save(path,job)
        finite(label,[binaries['inspector'],'-test.v','-test.run=^TestS11StoppedHistoryCaptureFromJob$','-test.timeout='+str(max(1,int(deadline-time.monotonic())))+'s'],{'CEC_S11_STOPPED_CAPTURE_JOB':str(path)})
        need(read(dest/'capture.json')['sources_unchanged'] is True,'CAPTURE_UNCHANGED')
    def app(i):
        command=[binaries['node'],'--dpos-operational-entry']
        for key,value in [('--genesis',root/f'v{i}/engine/config/genesis.json'),('--genesis-sha256',native_sha),('--config-hash',public['config_hash_hex']),('--native-helper',binaries['helper']),('--profile',root/'profile'),('--store',root/f'v{i}/writer/db'),('--identity',root/f'v{i}/writer/identity'),('--listen',nodes[i]['abci']),('--engine-rpc',nodes[i]['rpc']),('--reopen-native-history',out/f'f2-history/slot-{i}')]:command.extend([key,value])
        return command
    def engine(i):return [binaries['guard'],'start','--home',root/f'v{i}/engine','--guard-dir',root/f'v{i}/guard','--run-id',network['run_id'],'--cec-config-hash',public['config_hash_hex'],'--genesis-sha256',native_sha]
    try:
        capture('f2-history',2)
        phase('stopped');phase('refusals');phase('constructed')
        apps=[(f'app-reopen-{i}',spawn(f'app-reopen-{i}',app(i))) for i in range(3)]
        def listening():
            for n in nodes[:3]:
                host,port=n['abci'].split(':')
                with socket.create_connection((host,int(port)),timeout=min(1,max(.01,deadline-time.monotonic()))):pass
            return True
        p4.wait_until(deadline,[p for _,p in apps],listening,'F1_REOPENED_LISTEN')
        phase('query')
        need([p4.native_cut(root,i) for i in range(3)]==cut['cuts'],'ORIGINAL_CUTS_BEFORE_START')
        need([v['height'] for v in views()]==[2,2,2],'REOPENED_F2_BEFORE_ENGINES')
        save(out/'before-native.json',{'elapsed_seconds':time.monotonic()-start,'L_i':[2,2,2],'reopened_heights':[2,2,2]})
        need(time.monotonic()<deadline,'F1_DEADLINE_BEFORE_NATIVE_ATTEMPT')
        save(out/'native-attempt.json',{'started_monotonic':time.monotonic(),'original_deadline_monotonic':deadline,'count':3})
        engines=[(f'engine-reopen-{i}',spawn(f'engine-reopen-{i}',engine(i))) for i in range(3)]
        def reached():
            heights=[int(p4.bounded_rpc(n,'/status',deadline)[1]['sync_info']['latest_block_height']) for n in nodes[:3]]
            need(max(heights)<7 and max(v['height'] for v in views())<7,'STOP_BEFORE_E7')
            return min(heights)>=4 and min(v['height'] for v in views())>=3
        p4.wait_until(deadline,[p for _,p in apps+engines],reached,'FRESH_C3_SIGNED_H4')
        # Immutable separate post-native capture supplies every Stage on final
        # cold-open, including a later latest checkpoint if one was activated.
        save(out/'native-stop.json',p4.stop_native(engines,apps,deadline))
        floors=[v['height'] for v in views()];need(len(set(floors))==1 and 4<=floors[0]<7,'FINAL_STOPPED_FLOOR')
        save(out/'app-stop.json',p4.stop_apps(apps,deadline))
        capture('final-history',floors[0])
        # Reuse exact signature/prefix matcher with a read-only view of original
        # custody and the newly captured public H4. No original file is changed.
        class ViewRoot:
            def __truediv__(self,name):return (out/'final-history/slot-0'/str(name).removeprefix('history/') if str(name).startswith('history/') else root/name)
        save(out/'fresh-precommits.json',p4.fresh_precommits(ViewRoot(),nodes,cut['cuts'],3,4))
        phase('final')
        need(time.monotonic()<deadline,'F1_ACCEPTANCE_DEADLINE')
        result.update(status='PASS',F=2,L_i=[2,2,2],C=3,H=4,final_height=floors[0])
    except BaseException as error:
        result['error']=f'{type(error).__name__}: {error}';raise
    finally:
        result['cleanup']=p4.cleanup(owned);result['commands']=owned.records
        result['elapsed_seconds']=time.monotonic()-start;result['all_reaped']=all(p.returncode is not None for _,p in owned.children)
        if result['elapsed_seconds']>300:result['status']='FAIL';result['cleanup_budget_overrun']=True
        save(out/(prefix+'result.json'),result)


def main():
    os.umask(0o077)
    def interrupted(signum,frame):
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        signal.signal(signal.SIGINT,signal.SIG_IGN)
        raise KeyboardInterrupt("F1 controller interrupted")
    signal.signal(signal.SIGTERM,interrupted)
    signal.signal(signal.SIGINT,interrupted)
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--continue-retained-f2',action='store_true',required=True);parser.add_argument('--artifact-build',required=True);parser.add_argument('--root',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    store,build_id,build=preflight(args.artifact_build,args.root);execute(args.root,args.output,store,build_id,build)

if __name__=='__main__':main()
