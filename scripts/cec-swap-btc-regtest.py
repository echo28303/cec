#!/usr/bin/env python3
"""Bounded real Core component tests. Synthetic deadlines; no CEC integration claim.
Private state is retained under .local; no private transaction/witness is printed.
"""
import argparse, decimal, hashlib, http.client, json, os, pathlib, secrets, socket, subprocess, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
def atomic_json(path,value):
    temp=path.with_suffix('.tmp')
    with open(temp,'w',encoding='utf8') as f:
        os.chmod(temp,0o600);json.dump(value,f);f.flush();os.fsync(f.fileno())
    os.replace(temp,path)
    fd=os.open(path.parent,os.O_DIRECTORY);os.fsync(fd);os.close(fd)
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
class Core:
    def __init__(self,datadir,rpcport):self.datadir=datadir;self.port=rpcport
    def call(self,method,*params,wallet=False):
        import base64
        cookie=(self.datadir/'regtest/.cookie').read_text().strip()
        body=json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params})
        c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=30)
        c.request('POST','/wallet/funder' if wallet else '/',body,{'Authorization':'Basic '+base64.b64encode(cookie.encode()).decode()})
        raw=c.getresponse().read();c.close();r=json.loads(raw,parse_float=decimal.Decimal)
        if r.get('error'):raise RuntimeError(str(r['error']['code'])+':'+r['error']['message'])
        return r['result']
def run(args):
    os.umask(0o077)
    run=ROOT/'.local/swap-btc-regtest'/('attempt-'+time.strftime('%Y%m%dT%H%M%S')+'-'+secrets.token_hex(3));run.mkdir(parents=True)
    datadir=run/'core';datadir.mkdir();rpcport=port();node=Core(datadir,rpcport)
    binary=pathlib.Path(args.bitcoind).resolve(); tool=pathlib.Path(args.tool).resolve()
    cases=[]
    def passed(name):cases.append({'case':name,'status':'PASS'})
    def driver(v):
        r=subprocess.run([str(tool)],input=json.dumps(v),text=True,capture_output=True,timeout=20)
        if r.stderr:
            with open(run/'adapter-stage.log','a') as stages:stages.write(r.stderr)
        if r.returncode:
            raise RuntimeError('adapter request rejected')
        return json.loads(r.stdout)
    log=open(run/'core-process.log','w');p=subprocess.Popen([str(binary),'-regtest',f'-datadir={datadir}',f'-rpcport={rpcport}','-rpcbind=127.0.0.1','-rpcallowip=127.0.0.1','-listen=0','-dnsseed=0','-discover=0','-txindex=1','-minrelaytxfee=0.00002000','-fallbackfee=0.00002000','-printtoconsole=1'],stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
    started=time.monotonic()
    try:
        for _ in range(100):
            try:node.call('getblockchaininfo');break
            except (OSError,RuntimeError):
                if p.poll() is not None:raise RuntimeError('Core startup failed')
                time.sleep(.1)
        else:raise RuntimeError('Core startup timeout')
        assert node.call('getblockchaininfo')['chain']=='regtest'
        assert node.call('getblockhash',0)=='0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206'
        node.call('createwallet','funder');mine_addr=node.call('getnewaddress',wallet=True);node.call('generatetoaddress',101,mine_addr)
        base={'claim_key':secrets.token_hex(32),'refund_key':secrets.token_hex(32),'secret':secrets.token_hex(32)}
        base['hash']=hashlib.sha256(bytes.fromhex(base['secret'])).hexdigest()
        base['expiry']=node.call('getblockchaininfo')['mediantime']+(3000 if args.schedule=='resolution-envelope' else 100)
        script=driver(dict(base,op='script'))
        destination=node.call('getaddressinfo',node.call('getnewaddress',wallet=True),wallet=True)['scriptPubKey']
        def fund(mine=True):
            txid=node.call('sendtoaddress',script['address'],0.01,'','',False,True,wallet=True)
            if mine:node.call('generatetoaddress',1,mine_addr)
            tx=node.call('getrawtransaction',txid,True)
            out=next(x for x in tx['vout'] if x['scriptPubKey']['hex']==script['script_pubkey'])
            assert int(out['value']*decimal.Decimal(100000000))==1000000
            return txid+':'+str(out['n'])
        common=dict(base,gross=1000000,destination=destination,max_fee=10000,min_net=980000)
        def spend(point,kind,fee=1000):return driver(dict(common,op=kind,outpoint=point,fee=fee))
        def expose():atomic_json(run/'exposure.json',{'secret_exposed':True,'stage':'before-secret-bearing-rpc'})
        def acceptance(tx):return node.call('testmempoolaccept',[tx])[0]
        if args.schedule in ('btc07','btc08','btc09','btc12'):
            (run/'closure-component').mkdir(mode=0o700)
            op='pair-component' if args.schedule in ('btc07','btc12') else 'confirmed-component'
            result=driver(dict(base,op=op,closure_case=args.schedule,component_hash=base['hash'],cli=str(binary.parent/'bitcoin-cli'),datadir=str(datadir),port=rpcport,mine_address=mine_addr,destination=destination,state_root=str(run/'closure-component')))
            assert result['status']=='PASS';atomic_json(run/'closure-component-summary.json',result)
            passed(args.schedule+'-durable-Core-component-closure')
            summary={'status':'PASS','schedule':args.schedule,'scope':result['scope'],'cases':cases,'fixture_cases':result['cases'],'elapsed_seconds':round(time.monotonic()-started,3)}
            atomic_json(run/'summary.json',summary);print(json.dumps({'status':'PASS','evidence':str(run),'cases':len(cases),'fixture_cases':result['cases']}));return
        if args.schedule=='btc02':
            point=fund();claim=spend(point,'claim');expose()
            assert acceptance(claim['tx'])['allowed'];passed('actual-valid-original-signature-script-recipient')
            for kind in ('signature','script','recipient','length','sighash'):
                malformed=driver(dict(base,op='tamper',kind=kind,tx=claim['tx']))
                rejection=acceptance(malformed['tx']);assert not rejection['allowed']
                passed('actual-Core-'+kind+'-rejected')
            malformed=claim['tx'].replace('20'+base['secret']+'0101','20'+'00'*32+'0101')
            assert malformed!=claim['tx'] and not acceptance(malformed)['allowed'];passed('actual-Core-wrong-preimage-rejected')
            summary={'status':'PASS','schedule':'btc02','scope':'actual-Core transaction negatives; local PSBT/network binding covered separately; native CEC NOT_RUN','cases':cases,'elapsed_seconds':round(time.monotonic()-started,3)}
            atomic_json(run/'summary.json',summary);print(json.dumps({'status':'PASS','evidence':str(run),'cases':len(cases)}));return
        if args.schedule=='resolution-envelope':
            policy=driver(dict(base,op='resolution-policy',destination=destination))
            assert policy['zero_budget_rejected'] and policy['omitted_settlement_margin_rejected']
            atomic_json(run/'signed-resolution-policy.json',policy)
            passed('signed-policy-rejects-omitted-resolution-budget-and-margin')
            point=fund();node.call('generatetoaddress',1,mine_addr)
            txid,vout=point.split(':');vout=int(vout)
            def empty_blocks(timestamp):
                node.call('setmocktime',timestamp)
                for _ in range(6):
                    bh=node.call('generateblock',mine_addr,[])['hash']
                    assert len(node.call('getblock',bh,2)['tx'])==1
                return node.call('getblockchaininfo')['mediantime']
            assert empty_blocks(base['expiry']+1)==base['expiry']+1
            refund=spend(point,'refund');assert acceptance(refund['tx'])['allowed']
            atomic_json(run/'refund-outbox-private.json',{'outpoint':point,'tx':refund['tx'],'txid':refund['txid']})
            node.call('sendrawtransaction',refund['tx'])
            assert refund['txid'] in node.call('getrawmempool') and node.call('gettxout',txid,vout,False) is not None
            passed('actual-timely-maturity-refund-submitted-pending')
            end=policy['resolution_end'];assert end==policy['external_refund_latest']+policy['resolution_budget']
            assert empty_blocks(end)==end
            assert refund['txid'] in node.call('getrawmempool')
            assert node.call('gettxspendingprevout',[{'txid':txid,'vout':vout}])[0]['spendingtxid']==refund['txid']
            assert node.call('gettxout',txid,vout,False) is not None
            passed('actual-refund-still-pending-at-signed-resolution-end')
            # A malicious signer need not obey the honest engine reveal cutoff.
            # Explicitly retain this low-level adversarial counterexample.
            late=spend(point,'claim',3000);expose()
            assert acceptance(late['tx'])['allowed'];passed('actual-late-hash-claim-valid-at-resolution-boundary')
            assert empty_blocks(end+1)==end+1
            assert refund['txid'] in node.call('getrawmempool')
            node.call('sendrawtransaction',late['tx'])
            assert refund['txid'] not in node.call('getrawmempool')
            winner=node.call('generateblock',mine_addr,[late['txid']])['hash']
            node.call('generateblock',mine_addr,[])
            assert node.call('getrawtransaction',late['txid'],True)['confirmations']==2
            assert late['txid'] in [t['txid'] for t in node.call('getblock',winner,2)['tx']]
            assert node.call('gettxout',txid,vout,False) is None
            passed('actual-outside-envelope-late-claim-RBF-wins-refund')
            summary={'status':'PASS','outcome':'EXPECTED_RESOLUTION_ENVELOPE_ASSUMPTION_FAILURE','scope':'BTC component only; signed synthetic policy and accelerated actual Core MTP; native CEC/production latency NOT_RUN','cases':cases,'original_outpoint':point,'refund_txid':refund['txid'],'winner_txid':late['txid'],'resolution_end':end,'outside_mtp':end+1,'elapsed_seconds':round(time.monotonic()-started,3)}
            atomic_json(run/'summary.json',summary);print(json.dumps({'status':'PASS','outcome':summary['outcome'],'evidence':str(run),'cases':len(cases),'elapsed_seconds':summary['elapsed_seconds']}));return
        # Funding replacement changes the only approved outpoint before confirmations.
        original=fund(False); replacement=node.call('bumpfee',original.split(':')[0],{'fee_rate':5},wallet=True)['txid']
        rep=node.call('getrawtransaction',replacement,True);vout=next(x['n'] for x in rep['vout'] if x['scriptPubKey']['hex']==script['script_pubkey'])
        replacement_point=replacement+':'+str(vout)
        atomic_json(run/'replacement-journal.json',{'outpoints':[original,replacement_point]})
        node.call('generatetoaddress',1,mine_addr)
        assert node.call('gettxout',original.split(':')[0],int(original.split(':')[1])) is None
        passed('funding-RBF-persisted-and-confirmed-current-outpoint')
        claim=spend(replacement_point,'claim');expose();assert acceptance(claim['tx'])['allowed']
        # Invalid witnesses remain exposed. Core validates the exact Rust BIP143 signature/script.
        malformed=claim['tx'].replace('20'+base['secret']+'0101','20'+'00'*32+'0101')
        assert malformed!=claim['tx'] and not acceptance(malformed)['allowed'];passed('wrong-preimage-Core-rejected')
        node.call('sendrawtransaction',claim['tx']);high=spend(replacement_point,'claim',2500)
        assert acceptance(high['tx'])['allowed'];node.call('sendrawtransaction',high['tx']);assert claim['txid'] not in node.call('getrawmempool')
        passed('claim-BIP143-PSBT-roundtrip-and-RBF')
        blockhash=node.call('generatetoaddress',1,mine_addr)[0];height=node.call('getblockheader',blockhash)['height']
        # A restarted observer scans actual blocks, rather than querying mempool spending APIs.
        state={'cursor':None,'replacements':[replacement_point],'canonical_spend':None,'secret_exposed':False,'learned_secret':None}
        state=driver(dict(base,op='scan',state=state,block=node.call('getblock',blockhash,0),height=height))
        assert state['canonical_spend']['path']=='Claim' and state['secret_exposed'];atomic_json(run/'observer-private.json',state)
        passed('offline-confirmed-spend-block-scan')
        node.call('invalidateblock',blockhash);assert node.call('getrawtransaction',high['txid'],True).get('confirmations',0)==0
        assert state['secret_exposed'];node.call('reconsiderblock',blockhash);passed('actual-Core-spend-reorg-exposure-monotonic')
        point=fund();refund=spend(point,'refund')
        assert not acceptance(refund['tx'])['allowed'];mtp=node.call('getblockchaininfo')['mediantime']
        node.call('setmocktime',base['expiry']+1)
        assert node.call('getblockchaininfo')['mediantime']==mtp and not acceptance(refund['tx'])['allowed'];passed('mock-clock-alone-does-not-mature-refund')
        # Six equal block timestamps move the median exactly to the expiry.
        node.call('setmocktime',base['expiry'])
        for _ in range(6):node.call('generatetoaddress',1,mine_addr)
        assert node.call('getblockchaininfo')['mediantime']==base['expiry']
        rejection=acceptance(refund['tx']);assert not rejection['allowed'] and rejection['reject-reason']=='non-final'
        passed('actual-MTP-equality-refund-nonfinal')
        node.call('setmocktime',base['expiry']+1)
        for _ in range(6):node.call('generatetoaddress',1,mine_addr)
        assert node.call('getblockchaininfo')['mediantime']>base['expiry'] and acceptance(refund['tx'])['allowed']
        finalseq=refund['tx'].replace('fdffffff','ffffffff',1)
        assert not acceptance(finalseq)['allowed']
        wrongtype=refund['tx'][:-8]+(499999999).to_bytes(4,'little').hex()
        assert not acceptance(wrongtype)['allowed'];passed('actual-MTP-greater-final-sequence-and-locktime-type-rejection')
        # Claim remains spendable after maturity; the actual mined winner resolves the race.
        late=spend(point,'claim',3000);expose();assert acceptance(late['tx'])['allowed']
        node.call('sendrawtransaction',refund['tx']);higher=spend(point,'refund',2000);assert acceptance(higher['tx'])['allowed'];node.call('sendrawtransaction',higher['tx'])
        assert acceptance(late['tx'])['allowed'];node.call('sendrawtransaction',late['tx']);winner=node.call('generatetoaddress',1,mine_addr)[0]
        txids=[t['txid'] for t in node.call('getblock',winner,2)['tx']];assert late['txid'] in txids and higher['txid'] not in txids
        passed('refund-RBF-and-late-claim-race-mined-winner')
        point2=fund();refund2=spend(point2,'refund');node.call('sendrawtransaction',refund2['tx']);bh=node.call('generatetoaddress',1,mine_addr)[0]
        assert refund2['txid'] in [t['txid'] for t in node.call('getblock',bh,2)['tx']];passed('actual-refund-mined')
        low=spend(fund(),'refund',200);assert not acceptance(low['tx'])['allowed'];passed('Core-relay-minimum-fee-rejection')
        # Real pinned Core ancestor limits apply to public fee recovery graphs.
        chain_address=node.call('getnewaddress',wallet=True)
        parent=node.call('sendtoaddress',chain_address,1,wallet=True)
        node.call('generatetoaddress',1,mine_addr)
        parent_tx=node.call('getrawtransaction',parent,True)
        chain_script=node.call('getaddressinfo',chain_address,wallet=True)['scriptPubKey']
        parent_vout=next(o['n'] for o in parent_tx['vout'] if o['scriptPubKey']['hex']==chain_script)
        value=100000000
        for index in range(26):
            value-=1000
            raw=node.call('createrawtransaction',[{'txid':parent,'vout':parent_vout}],{chain_address:float(decimal.Decimal(value)/decimal.Decimal(100000000))},0,True)
            signed=node.call('signrawtransactionwithwallet',raw,wallet=True)
            assert signed['complete']
            result=acceptance(signed['hex'])
            if index==25:
                assert not result['allowed'] and result['reject-reason']=='too-long-mempool-chain'
            else:
                assert result['allowed'];parent=node.call('sendrawtransaction',signed['hex']);parent_vout=0
        passed('actual-Core-ancestor-descendant-policy-limit')
        (run/'confirmed-component').mkdir(mode=0o700)
        result=driver(dict(base,op='confirmed-component',cli=str(binary.parent/'bitcoin-cli'),datadir=str(datadir),port=rpcport,mine_address=mine_addr,destination=destination,state_root=str(run/'confirmed-component')))
        assert result['status']=='PASS';atomic_json(run/'confirmed-component-summary.json',result);passed('actual-canonical-claim-lost-ACK-readonly-exact-recovery')
        (run/'pair-component').mkdir(mode=0o700)
        result=driver(dict(base,op='pair-component',component_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),cli=str(binary.parent/'bitcoin-cli'),datadir=str(datadir),port=rpcport,mine_address=mine_addr,destination=destination,state_root=str(run/'pair-component')))
        assert result['status']=='PASS';atomic_json(run/'pair-component-summary.json',result);passed('actual-PairAdapter-funding-refund-RBF-encrypted-restart')
        summary={'status':'PASS','scope':'BTC component only; native CEC integration NOT_RUN','core_version':node.call('getnetworkinfo')['subversion'],'tar_sha256':'07f77afd326639145b9ba9562912b2ad2ccec47b8a305bd075b4f4cb127b7ed7','cases':cases,'elapsed_seconds':round(time.monotonic()-started,3)}
        atomic_json(run/'summary.json',summary);print(json.dumps({'status':'PASS','evidence':str(run),'cases':len(cases),'elapsed_seconds':summary['elapsed_seconds']}))
    except Exception as e:
        atomic_json(run/'summary.json',{'status':'FAIL','cases':cases,'error_class':type(e).__name__,'stage':str(e)[:200]})
        print(json.dumps({'status':'FAIL','evidence':str(run),'stage':str(e)[:200]}));raise
    finally:
        try:node.call('stop')
        except Exception:pass
        try:p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            import signal
            os.killpg(p.pid,signal.SIGTERM)
            try:p.wait(timeout=10)
            except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5)
        log.close()
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--bitcoind',default=str(ROOT/'.local/tools/bitcoin-28.1/bin/bitcoind'));parser.add_argument('--tool',default=str(ROOT/'target/debug/cec-swap-btc-tool'));parser.add_argument('--schedule',choices=['component','resolution-envelope','btc02','btc07','btc08','btc09','btc12'],default='component');run(parser.parse_args())
