#!/usr/bin/env python3
"""S08 protected-package real-Core recovery component; synthetic native context.

Uses the production wallet capture/import/runtime association APIs. No native funds.
"""
import argparse
import hashlib
import importlib.util
import copy
import json
import os
from pathlib import Path
import socket
import signal
import subprocess
import time
from decimal import Decimal

def need(value, code):
    if not value: raise RuntimeError(code)
def encode(value): return json.dumps(value,separators=(',',':')).encode()
def digest(path): return list(hashlib.sha256(Path(path).read_bytes()).digest())
def sats(value):
    exact=Decimal(str(value))*100000000
    need(not isinstance(value,float) and exact==exact.to_integral_value(),'EXACT_DECIMAL')
    return int(exact)
def run(args):
    root=args.root.resolve()
    need(not root.exists(),'FRESH_COMPONENT_ROOT_REQUIRED')
    root.mkdir(mode=0o700,parents=True)
    started_budget=time.monotonic()
    (root/'deadline.json').write_bytes(encode(dict(scope='S08 external Core component',parent_seconds=900,cleanup_seconds=60,admission_monotonic=started_budget+840,parent_monotonic=started_budget+900)))
    def expired(*_): raise RuntimeError('S08_CORE_COMPONENT_ADMISSION_EXPIRED')
    signal.signal(signal.SIGALRM,expired);signal.alarm(840)
    data=root/'core';data.mkdir(mode=0o700)
    (data/'bitcoin.conf').write_text('dustrelayfee=0.00003000\n')
    (data/'bitcoin.conf').chmod(0o600)
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1',0));port=reservation.getsockname()[1]
    daemon=args.bitcoind.resolve();cli=args.bitcoin_cli.resolve();tool=args.tool.resolve()
    def rpc(method,parameters=(),wallet=None):
        command=[str(cli),'-regtest','-rpcconnect=127.0.0.1','-stdin',f'-datadir={data}',f'-rpcport={port}']
        if wallet:command.append('-rpcwallet='+wallet)
        p=subprocess.run(command+[method],input=b''.join(str(v).encode()+b'\n' for v in parameters),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60)
        need(p.returncode==0,'CORE_'+method)
        raw=p.stdout.strip()
        if not raw:return None
        try:return json.loads(raw,parse_float=Decimal)
        except json.JSONDecodeError:return raw.decode()
    def utility(request,ok=True):
        p=subprocess.run([str(tool)],input=encode(request),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=300)
        if not ok:return p.returncode!=0
        need(p.returncode==0,'BTC_TOOL_'+str(request.get('op'))+'_'+str(request.get('phase')))
        return json.loads(p.stdout)
    marker=root/'lose-accepted-result'
    # A selected transport fault: real Core accepts the exact bytes, then the
    # pinned wrapper discards precisely that accepted response. It never logs
    # stdin, raw bytes, keys or RPC failures.
    wrapper=root/'fault-cli'
    wrapper.write_text('#!/usr/bin/env python3\nimport subprocess,sys\nfrom pathlib import Path\nREAL='+repr(str(cli))+'\nMARKER=Path('+repr(str(marker))+')\np=subprocess.run([REAL,*sys.argv[1:]],stdin=sys.stdin.buffer,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)\nif p.returncode==0 and sys.argv[-1]=="sendrawtransaction" and MARKER.exists():\n MARKER.unlink();sys.exit(1)\nsys.stdout.buffer.write(p.stdout);sys.exit(p.returncode)\n')
    wrapper.chmod(0o700)
    process=subprocess.Popen([str(daemon),'-regtest','-server=1','-listen=0','-discover=0','-dnsseed=0','-connect=0','-txindex=1','-fallbackfee=0.00002000','-rpcbind=127.0.0.1','-rpcallowip=127.0.0.1',f'-rpcport={port}',f'-datadir={data}'],stdin=subprocess.DEVNULL,stdout=(root/'daemon.log').open('ab'),stderr=subprocess.STDOUT)
    module_path=Path(__file__).resolve().parents[3]/'scripts/swaps-s08-component-lib.py'
    spec=importlib.util.spec_from_file_location('s08_component_lib',module_path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    component=module.WalletComponent(args.wallet_test,root/'wallet-calls')
    checks=[]
    started=time.monotonic()
    try:
        until=time.monotonic()+60
        while True:
            need(process.poll() is None,'OWNED_DAEMON_START')
            try:rpc('getblockcount');break
            except RuntimeError:
                need(time.monotonic()<until,'CORE_START_TIMEOUT');time.sleep(.2)
        wallet='btc-component';rpc('createwallet',[wallet]);address=rpc('getnewaddress',['mining','bech32'],wallet)
        expiry=int(time.time())-500
        rpc('setmocktime',[str(expiry-1000)]);rpc('generatetoaddress',['101',address])
        claim_key=os.urandom(32).hex();refund_key=os.urandom(32).hex()
        claim=utility(dict(op='key-info',key=claim_key));refund=utility(dict(op='key-info',key=refund_key))
        secret=os.urandom(32)
        escrow=dict(hash=list(hashlib.sha256(secret).digest()),claim_key=claim['public_key'],refund_key=refund['public_key'],expiry=expiry)
        script=utility(dict(op='script',key=refund_key,escrow=escrow))
        coins={}
        for name,actor,amount in [('funding',refund,'0.01010000'),('refund',refund,'0.00100000'),('claim',claim,'0.00100000')]:
            transaction=rpc('sendtoaddress',[actor['address'],amount],wallet)
            parent=rpc('getrawtransaction',[transaction]);decoded=rpc('decoderawtransaction',[parent])
            points=[o['n'] for o in decoded['vout'] if sats(o['value'])==sats(amount) and o['scriptPubKey']['hex']==actor['script']]
            need(len(points)==1,'EXACT_SETUP_COIN');coins[name]=dict(parent=parent,vout=points[0],txid=transaction)
        rpc('generatetoaddress',['2',address])
        def coin(name):return {key:coins[name][key] for key in ('parent','vout')}
        descriptors=rpc('listdescriptors',[],wallet)
        stable=[wallet,sorted((d['desc'],d['active'],d['internal']) for d in descriptors['descriptors'])]
        network=rpc('getnetworkinfo')
        policy=dict(escrow=escrow,bitcoind=str(daemon),bitcoind_sha256=digest(daemon),bitcoin_cli=str(wrapper),bitcoin_cli_sha256=digest(wrapper),core_version=network['version'],datadir=str(data),port=port,wallet=wallet,wallet_descriptor_sha256=list(hashlib.sha256(encode(stable)).digest()),anchor=dict(height=1,hash=rpc('getblockhash',['1'])),claim_fee_reserve=coins['claim']['txid']+':'+str(coins['claim']['vout']),refund_fee_reserve=coins['refund']['txid']+':'+str(coins['refund']['vout']),confirmations=2,maximum_tip_age=7200,maximum_scan_blocks=8192,minimum_sat_vbyte=2,dust_relay_sat_kvb=3000,incremental_relay_sat_kvb=sats(network['incrementalfee']))
        if args.service_preflight_only:
            need(args.denied_source is not None,'EXPLICIT_DENIED_SOURCE_REQUIRED')
            source=args.denied_source.resolve()/'forbidden-private-source'
            need(not source.exists(),'DIRECT_ORIGINAL_SOURCE_VISIBLE')
            aliases=[]
            for pid in Path('/proc').iterdir():
                if not pid.name.isdigit(): continue
                alias=pid/'root'/source.relative_to('/')
                need(not alias.exists(),'PROCESS_ROOT_ORIGINAL_SOURCE_VISIBLE')
                aliases.append(int(pid.name))
            checked=component.call('bitcoin',dict(phase='service-preflight',policy=policy))
            need(checked['selected_service_verified'],'REAL_CORE_SERVICE_PROVENANCE')
            result=dict(status='PASS',scope='REAL_CORE_PRIVATE_PID_NAMESPACE_PROVENANCE_AND_SOURCE_DENIAL_PREFLIGHT_ONLY',
                source_denied=True,visible_process_root_aliases_checked=aliases,core_pid=process.pid,
                core_version=network['version'],policy=policy,elapsed_seconds=time.monotonic()-started)
        else:
            funding=utility(dict(op='fund-component',key=refund_key,inputs=[coin('funding')],script=script['script_pubkey'],principal_sats=1000000,fee_sats=1000))
            rpc('sendrawtransaction',[funding['tx']]);rpc('generatetoaddress',['2',address])
            principal=dict(parent=funding['tx'],vout=0)
            actor=root/'original';actor.mkdir(mode=0o700)
            key_file=actor/'swap-external-key';key_file.write_bytes(bytes.fromhex(refund_key));key_file.chmod(0o600)
            selection_file=actor/'selection.json'
            selection=dict(backend='bitcoin',policy=policy,signer_key=dict(path=str(key_file),sha256_hex=hashlib.sha256(key_file.read_bytes()).hexdigest()))
            selection_file.write_bytes(encode(selection));selection_file.chmod(0o600)
            request=dict(policy=policy,key_file=str(key_file),directory=str(actor/'journal'),keyring=str(actor/'keyring'),
                         funding_txid=funding['txid'],fee_coin=coin('refund'),fee_sats=1000)
            approved=component.call('bitcoin',dict(request,phase='fixture'))
            request['approved_terms']=approved
            rpc('setmocktime',[str(expiry+1)]);rpc('generatetoaddress',['6',address])
            prepared=component.call('bitcoin',dict(request,phase='prepare'))
            request['attempt_id']=prepared['attempt_id']
            def capture(req,actor,label,opening=None):
                package=root/(label+'.age');receipt=root/(label+'.receipt.json');expected=root/(label+'.expected.json')
                opening=opening or root/'component-opening'
                value=component.call('package',dict(phase='capture',backend='bitcoin',approved_terms=approved,
                    role='external-contributor',directory=req['directory'],keyring=req['keyring'],
                    selection_file=req.get('selection_file',str(actor/'selection.json')),signer_file=req['key_file'],
                    package_file=str(package),receipt_file=str(receipt),expected_file=str(expected),opening_file=str(opening)))
                return dict(package_file=str(package),receipt_file=str(receipt),expected_file=str(expected),opening_file=str(opening))
            def activate(bundle,actor,refusal=False):
                selected=dict(backend='bitcoin',policy=policy,signer_key=dict(path=str(actor/'swap-external-key'),
                    sha256_hex=selection['signer_key']['sha256_hex']))
                return component.call('package',dict(bundle,phase='activate',backend='bitcoin',
                    destination=str(actor),selection=selected),refusal=refusal)
            first=capture(request,actor,'unsigned-checkpoint')
            refusal_checks=module.negative_imports(component,first,root/'refusals')
            restored=root/'restored-one';installed=activate(first,restored)
            r=dict(request,**{k:installed[k] for k in ('directory','keyring','key_file')},relocated=False)
            signed=component.call('bitcoin',dict(r,phase='sign'))
            marker.touch(mode=0o600)
            submitted=component.call('bitcoin',dict(r,relocated=False,phase='submit'))
            need(submitted['accepted_result'] is False and not marker.exists(),'ACCEPTED_RESULT_LOST')
            pending_ids=rpc('getrawmempool');need(len(pending_ids)==1,'ONE_ORIGINAL_PENDING')
            txid=pending_ids[0];raw=rpc('getrawtransaction',[txid]);decoded=rpc('decoderawtransaction',[raw])
            need(len(decoded['vin'])==2 and [(i['txid'],i['vout']) for i in decoded['vin']]==[(funding['txid'],0),(coins['refund']['txid'],coins['refund']['vout'])], 'EXACT_ORIGINAL_TWO_INPUTS')
            need(sats(decoded['vout'][0]['value'])==1000000 and sats(decoded['vout'][1]['value'])==99000,'FULL_PRINCIPAL_AND_ACTOR_CHANGE')
            checks.append('restored factor signs mature exact original two-input Refund; Core accepts and transport discards result')
            r['relocated']=False;r['selection_file']=installed['selection_file']
            second=capture(r,restored,'pending-checkpoint',Path(first['opening_file']))
            stale=dict(first,receipt_file=second['receipt_file'],expected_file=second['expected_file'])
            activate(stale,root/'stale-refused',refusal=True)
            need(not (root/'stale-refused').exists(),'REFUSAL_IS_INACTIVE')
            again=root/'restored-two';installed2=activate(second,again)
            r2=dict(r,**{k:installed2[k] for k in ('directory','keyring','key_file')},relocated=False)
            def journal_stats(req):
                files=[p for p in Path(req['directory']).iterdir() if p.is_file()]
                return dict(entries=sum(p.suffix=='.age' for p in files),bytes=sum(p.stat().st_size for p in files))
            pending=component.call('bitcoin',dict(r2,phase='query'))
            need(pending['charge'] is None and pending['observation']['state']=='Pending' and pending['accounting']['unresolved_reserved']==1000,'RESTORED_EXACT_PENDING_QUERY')
            need(rpc('getrawmempool')==[txid],'QUERY_NO_NEW_TRANSACTION')
            changed_before=journal_stats(r2)
            rpc('generatetoaddress',['2',address]);r2['relocated']=False
            paid=component.call('bitcoin',dict(r2,phase='query'))
            changed_after=journal_stats(r2)
            paid_again=component.call('bitcoin',dict(r2,phase='query'))
            idle_after=journal_stats(r2)
            need(idle_after==changed_after and changed_after['entries']>changed_before['entries'],'CHANGED_ONLY_JOURNAL_GROWTH')
            need(paid['charge']['paid']==1000 and paid['accounting']['canonical_paid']==1000 and paid['accounting']['unresolved_reserved']==0 and paid_again['accounting']==paid['accounting'],'ONE_CANONICAL_FEE')
            need(rpc('getrawtransaction',[txid])==raw,'ORIGINAL_BYTES_UNCHANGED')
            checks.append('same protected package path restores signed pending original; query/mine/repeated query charges exactly once')
            result=dict(status='PASS',scope='GENUINE_CORE_RESTORED_EXTERNAL_COMPONENT_SYNTHETIC_NATIVE_NO_NATIVE_FUNDS',
                checks=checks,refusal_checks=refusal_checks+['older-complete-package-vs-independent-latest-receipt'],transaction=txid,wtxid=decoded['hash'],principal_sats=1000000,fee_sats=1000,
                original_inputs=[dict(txid=i['txid'],vout=i['vout']) for i in decoded['vin']],
                fee_change_sats=99000,captures=[first['receipt_file'],second['receipt_file']],
                calls=component.calls,elapsed_seconds=time.monotonic()-started,mocktime=True,phase_metrics=component.metrics,
                journal_measurement=dict(before_canonical=changed_before,after_canonical=changed_after,after_unchanged_query=idle_after))
    finally:
        signal.alarm(60)
        if process.poll() is None:
            try:rpc('stop')
            except Exception:process.terminate()
            process.wait(timeout=30)
        signal.alarm(0)
    result['cleanup']=dict(core_exit_observed=True,returncode=process.returncode)
    (root/'result.json').write_bytes(encode(result));print(json.dumps(result))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--tool',type=Path,required=True)
    parser.add_argument('--wallet-test',type=Path,required=True)
    parser.add_argument('--bitcoind',type=Path,required=True)
    parser.add_argument('--bitcoin-cli',type=Path,required=True)
    parser.add_argument('--service-preflight-only',action='store_true')
    parser.add_argument('--denied-source',type=Path)
    args=parser.parse_args();os.umask(0o077);run(args)
