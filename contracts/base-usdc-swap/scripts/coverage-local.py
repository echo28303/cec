#!/usr/bin/env python3
"""Named actual Anvil coverage cases. All native observations are explicit fixtures.
Only loopback, chain 31337, public disposable test preimage; no CEC launches.
"""
import argparse,hashlib,http.server,importlib.util,json,os,pathlib,socket,subprocess,threading,time,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[3]
SPEC=importlib.util.spec_from_file_location('localbase',ROOT/'scripts/cec-swap-base-local.py')
BASE=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(BASE)
def arr(s):return list(bytes.fromhex(s.removeprefix('0x')))
def private_json(path,value):path.write_text(json.dumps(value,indent=2)+'\n');os.chmod(path,0o600)
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--case',required=True,choices=['BASE-08','BASE-10','BASE-11','BASE-12']);args=parser.parse_args()
    os.umask(0o077)
    example=ROOT/'target/debug/examples/local_coverage_closure'
    if not example.is_file():raise BASE.LocalError('CLOSURE_EXAMPLE_BUILD_REQUIRED')
    run=ROOT/'.local/swap-base'/f'coverage-{args.case}-{time.time_ns()}';run.mkdir(mode=0o700)
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    counts={};dropped=[];drop=[False];results=[];stage='startup';server=None;child=None
    class Relay(http.server.BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def log_message(self,*args):pass
        def do_POST(self):
            body=self.rfile.read(int(self.headers['Content-Length']));request=json.loads(body);method=request['method'];counts[method]=counts.get(method,0)+1
            try:
                forwarded=urllib.request.Request(f'http://127.0.0.1:{port}',data=body,headers={'Content-Type':'application/json'})
                with urllib.request.urlopen(forwarded,timeout=15) as response:reply=response.read()
                if method=='eth_sendRawTransaction' and drop[0]:
                    if json.loads(reply).get('result') is None:raise BASE.LocalError('LOST_RESPONSE_NOT_ACCEPTED')
                    drop[0]=False;dropped.append('ACCEPTED_RESPONSE_DROPPED');self.close_connection=True;return
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(reply)));self.send_header('Connection','close');self.end_headers();self.wfile.write(reply)
            except Exception:self.close_connection=True
    try:
        log=(run/'anvil.log').open('w');os.chmod(run/'anvil.log',0o600)
        child=subprocess.Popen(['anvil','--host','127.0.0.1','--port',str(port),'--chain-id','31337','--silent'],stdout=log,stderr=log,start_new_session=True)
        rpc=None
        for _ in range(100):
            try:rpc=BASE.Rpc(f'http://127.0.0.1:{port}');break
            except BASE.LocalError:time.sleep(.05)
        if rpc is None:raise BASE.LocalError('ANVIL_START_FAILED')
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Relay);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        stage='setup';manifest=BASE.execute(rpc,{'action':'deploy'});b=manifest['accounts'][1]
        implementation=None
        if args.case=='BASE-12':
            original=manifest['token']
            fixture=json.loads((BASE.CONTRACT/'out/TokenProxyFixture.sol/TokenProxyFixture.json').read_text())
            deployed=rpc.send(manifest['accounts'][0],None,fixture['bytecode']['object']+BASE.address(original));assert deployed['success'];token=deployed['contract']
            escrow=rpc.send(manifest['accounts'][0],None,BASE.artifact('BaseUsdcSwap')['bytecode']['object']+BASE.address(token));assert escrow['success']
            def keccak(code):return subprocess.check_output(['cast','keccak',code],text=True).strip()
            manifest={**manifest,'token':token,'escrow':escrow['contract'],'token_runtime_keccak':keccak(rpc.call('eth_getCode',[token,'latest'])),'escrow_runtime_keccak':keccak(rpc.call('eth_getCode',[escrow['contract'],'latest'])),'fixture':'UpgradeableTokenProxy-NOT-CIRCLE'}
            implementation=[arr(original),arr(keccak(rpc.call('eth_getCode',[original,'latest'])))]
        for req in [{'action':'mint','token':manifest['token'],'recipient':b,'amount':1000000},{'action':'approve','token':manifest['token'],'escrow':manifest['escrow'],'sender':b,'amount':1000000}]:assert BASE.execute(rpc,req)['success']
        request={'endpoint':f'127.0.0.1:{server.server_address[1]}','identity':{'chain':31337,'token':arr(manifest['token']),'escrow':arr(manifest['escrow']),'token_code_hash':arr(manifest['token_runtime_keccak']),'escrow_code_hash':arr(manifest['escrow_runtime_keccak']),'implementation':implementation,'local_fixture':True},'signer':arr(b),'directory':str(run/'journal'),'keyring':str(run/'keyring'),'clock':int(BASE.latest(rpc)['timestamp'],16),'previous':None,'new_fee':None,'expected_failures':None}
        def phase(name,**values):
            nonlocal stage
            stage=name;started=time.monotonic();out=subprocess.run([str(example)],input=json.dumps({**request,**values,'phase':name}),text=True,capture_output=True,timeout=45)
            path=run/f'{name}-{len(results)+1}.log';path.write_text(out.stdout+out.stderr);os.chmod(path,0o600)
            results.append({'phase':name,'exit':out.returncode,'expected_exit':0,'seconds':time.monotonic()-started})
            if out.returncode:raise BASE.LocalError('CLOSURE_PHASE_FAILED')
            return json.loads(out.stdout)
        def count_financial():return {k:counts.get(k,0) for k in ['eth_estimateGas','eth_signTransaction','eth_sendRawTransaction']}
        if args.case=='BASE-10':
            before=count_financial();phase('strict');assert count_financial()==before
            assert BASE.execute(rpc,{'action':'balance','token':manifest['token'],'recipient':manifest['escrow']})['units']==0
            assertions=['genuinely signed strict finalized policy refused by actual synthetic-latest PairAdapter','zero estimate/sign/send calls','escrow remains unfunded']
        else:
            if args.case=='BASE-11':rpc.call('evm_setAutomine',[False])
            receipt=phase('start');tx='0x'+bytes(receipt['locator']).hex();old=rpc.call('eth_getTransactionByHash',[tx]);assert old
            if args.case=='BASE-11':
                assert rpc.call('eth_getTransactionReceipt',[tx]) is None
                gas=int(old['gas'],16);new_price=(int(old['maxFeePerGas'],16)*12+9)//10
                replacement=phase('replace',previous=receipt['payload_digest'],new_fee=gas*new_price);replacement_hash='0x'+bytes(replacement['locator']).hex();new=rpc.call('eth_getTransactionByHash',[replacement_hash]);assert new
                assert new['nonce']==old['nonce'] and new['input']==old['input'] and new['to']==old['to'] and new['value']==old['value']
                assert int(new['maxFeePerGas'],16)>int(old['maxFeePerGas'],16)
                rpc.call('evm_mine');rpc.call('evm_setAutomine',[True]);assert rpc.call('eth_getTransactionReceipt',[replacement_hash])['status']=='0x1'
                phase('observe',previous=receipt['payload_digest'],new_fee=gas*new_price)
                # Fresh original identities and journals for a separate accepted-lost-response effect.
                manifest2=BASE.execute(rpc,{'action':'deploy'});b2=manifest2['accounts'][1]
                for req in [{'action':'mint','token':manifest2['token'],'recipient':b2,'amount':1000000},{'action':'approve','token':manifest2['token'],'escrow':manifest2['escrow'],'sender':b2,'amount':1000000}]:assert BASE.execute(rpc,req)['success']
                request.update(identity={'chain':31337,'token':arr(manifest2['token']),'escrow':arr(manifest2['escrow']),'token_code_hash':arr(manifest2['token_runtime_keccak']),'escrow_code_hash':arr(manifest2['escrow_runtime_keccak']),'implementation':None,'local_fixture':True},directory=str(run/'lost-journal'),keyring=str(run/'lost-keyring'),clock=int(BASE.latest(rpc)['timestamp'],16))
                drop[0]=True;before=counts.get('eth_sendRawTransaction',0);lost=phase('start');assert dropped==['ACCEPTED_RESPONSE_DROPPED']
                known=rpc.call('eth_getTransactionReceipt',['0x'+bytes(lost['locator']).hex()]);assert known['status']=='0x1'
                again=phase('observe');assert again['locator']==lost['locator'] and again['payload_digest']==lost['payload_digest'];assert counts.get('eth_sendRawTransaction',0)==before+1
                request.update(directory=str(run/'reserve-journal'),keyring=str(run/'reserve-keyring'))
                # Separate escrow required so engine accepts genuinely unfunded terms.
                escrow=rpc.send(manifest2['accounts'][0],None,BASE.artifact('BaseUsdcSwap')['bytecode']['object']+BASE.address(manifest2['token']));assert escrow['success']
                request['identity']['escrow']=arr(escrow['contract']);request['identity']['escrow_code_hash']=arr(subprocess.check_output(['cast','keccak',rpc.call('eth_getCode',[escrow['contract'],'latest'])],text=True).strip())
                assert BASE.execute(rpc,{'action':'mint','token':manifest2['token'],'recipient':b2,'amount':1000000})['success']
                assert BASE.execute(rpc,{'action':'approve','token':manifest2['token'],'escrow':escrow['contract'],'sender':b2,'amount':1000000})['success']
                before_negative=count_financial();phase('reserve-negative');after_negative=count_financial();assert after_negative['eth_signTransaction']==before_negative['eth_signTransaction'] and after_negative['eth_sendRawTransaction']==before_negative['eth_sendRawTransaction']
                fulltopic=subprocess.check_output(['cast','keccak','Funded(bytes32,address,address,uint256,bytes32,uint64,bytes32,bytes32)'],text=True).strip()
                for address in [manifest['escrow'],manifest2['escrow']]:assert len(rpc.call('eth_getLogs',[{'address':address,'topics':[fulltopic],'fromBlock':'0x0','toBlock':'latest'}]))==1
                assertions=['actual same-nonce replacement mined once with exact input/payees/amount','replacement fee cap rejection','accepted send response dropped then exact digest/locator recovered without second broadcast','ETH emergency reserve refusal before signing/broadcast','one funding event per two independently owned escrows']
            else:
                fulltopic=subprocess.check_output(['cast','keccak','Funded(bytes32,address,address,uint256,bytes32,uint64,bytes32,bytes32)'],text=True).strip()
                logs=rpc.call('eth_getLogs',[{'address':manifest['escrow'],'topics':[fulltopic],'fromBlock':'0x0','toBlock':'latest'}]);assert len(logs)==1
                claimdata=BASE.data('claim(bytes32,bytes32)',[logs[0]['topics'][1][2:],'00'*32])
                if args.case=='BASE-12':
                    rpc.call('evm_setAutomine',[False]);rpc.call('eth_sendTransaction',[{'from':manifest['accounts'][2],'to':manifest['escrow'],'data':claimdata,'gas':'0x7a120'}]);phase('public-pending')
                    v2=json.loads((BASE.CONTRACT/'out/TokenProxyFixture.sol/TokenFixtureV2.json').read_text());impl=rpc.call('eth_sendTransaction',[{'from':manifest['accounts'][0],'data':v2['bytecode']['object'],'gas':'0x4c4b40'}]);rpc.call('evm_mine');v2addr=rpc.call('eth_getTransactionReceipt',[impl])['contractAddress'];rpc.call('evm_setAutomine',[True])
                    beforecode=rpc.call('eth_getCode',[manifest['token'],'latest']);assert rpc.send(manifest['accounts'][0],manifest['token'],BASE.data('setImplementationFixture(address)',[BASE.address(v2addr)]))['success'];assert rpc.call('eth_getCode',[manifest['token'],'latest'])==beforecode
                    phase('proxy-change');assert request['identity']['token']==arr(manifest['token'])
                    assertions=['actual delegatecall token funded','actual implementation address changed with proxy address/runtime unchanged','old implementation pin refused','public disclosure and protective recovery preserved']
                else:
                    funded_snapshot=rpc.call('evm_snapshot')
                    assert BASE.execute(rpc,{'action':'configure','token':manifest['token'],'mode':0,'paused':True})['success']
                    failed=rpc.send(manifest['accounts'][2],manifest['escrow'],claimdata);assert not failed['success'];phase('issuer-failure',expected_failures=1)
                    assert BASE.execute(rpc,{'action':'configure','token':manifest['token'],'mode':0,'paused':False})['success'];phase('issuer-clear',expected_failures=1)
                    assert BASE.execute(rpc,{'action':'balance','token':manifest['token'],'recipient':manifest['escrow']})['units']==1000000
                    assert BASE.execute(rpc,{'action':'balance','token':manifest['token'],'recipient':'0x'+'02'*20})['units']==0
                    assert BASE.execute(rpc,{'action':'deny','token':manifest['token'],'recipient':'0x'+'02'*20,'denied':True})['success']
                    assert not rpc.send(manifest['accounts'][2],manifest['escrow'],claimdata)['success'];phase('issuer-failure',expected_failures=2)
                    assert BASE.execute(rpc,{'action':'deny','token':manifest['token'],'recipient':'0x'+'02'*20,'denied':False})['success']
                    assert BASE.execute(rpc,{'action':'configure','token':manifest['token'],'mode':1,'paused':False})['success']
                    assert not rpc.send(manifest['accounts'][2],manifest['escrow'],claimdata)['success'];phase('issuer-failure',expected_failures=3)
                    assert BASE.execute(rpc,{'action':'configure','token':manifest['token'],'mode':0,'paused':False})['success'];phase('issuer-clear',expected_failures=3)
                    assert rpc.call('evm_revert',[funded_snapshot]);phase('issuer-clear',expected_failures=3)
                    # A separate fresh escrow proves the explicit EVM-revert classification without relying on a prior false-return marker.
                    manifest2=BASE.execute(rpc,{'action':'deploy'});b2=manifest2['accounts'][1]
                    for req in [{'action':'mint','token':manifest2['token'],'recipient':b2,'amount':1000000},{'action':'approve','token':manifest2['token'],'escrow':manifest2['escrow'],'sender':b2,'amount':1000000}]:assert BASE.execute(rpc,req)['success']
                    request.update(identity={'chain':31337,'token':arr(manifest2['token']),'escrow':arr(manifest2['escrow']),'token_code_hash':arr(manifest2['token_runtime_keccak']),'escrow_code_hash':arr(manifest2['escrow_runtime_keccak']),'implementation':None,'local_fixture':True},directory=str(run/'revert-journal'),keyring=str(run/'revert-keyring'),clock=int(BASE.latest(rpc)['timestamp'],16))
                    phase('start');logs2=rpc.call('eth_getLogs',[{'address':manifest2['escrow'],'topics':[fulltopic],'fromBlock':'0x0','toBlock':'latest'}]);assert len(logs2)==1
                    claim2=BASE.data('claim(bytes32,bytes32)',[logs2[0]['topics'][1][2:],'00'*32]);assert BASE.execute(rpc,{'action':'configure','token':manifest2['token'],'mode':2,'paused':False})['success']
                    assert not rpc.send(manifest2['accounts'][2],manifest2['escrow'],claim2)['success'];phase('issuer-failure',expected_failures=1)
                    assert BASE.execute(rpc,{'action':'configure','token':manifest2['token'],'mode':0,'paused':False})['success'];phase('issuer-clear',expected_failures=1)
                    assertions=['actual pause/recipient-denial/false-return/explicit-revert reject public exact claims','original active funding and full liability remain','operator status has typed explicit assumption failures','exposure and historical failures survive restriction removal/reopen and actual failed-block reorg','protective CEC claim remains suggested']
        result={'status':'PASS','case':args.case,'budget':'initial plus three diagnosed corrections maximum','results':results,'assertions':assertions,'rpc_method_counts':counts,'accepted_responses_dropped':len(dropped),'native_cec':'FIXTURE_ONLY_NOT_INTEGRATION','canonical_circle':'NOT_RUN','base_finality':'NOT_RUN','public_testnet':'NOT_RUN','private_run':str(run)};private_json(run/'summary.json',result);print(json.dumps(result))
    except Exception:
        result={'status':'FAIL','case':args.case,'stage':stage,'error':'NAMED_CLOSURE_FAILED','results':results,'rpc_method_counts':counts,'private_run':str(run)};private_json(run/'summary.json',result);print(json.dumps(result));raise
    finally:
        if server:server.shutdown();server.server_close()
        if child:
            child.terminate()
            try:child.wait(timeout=10)
            except subprocess.TimeoutExpired:child.kill();child.wait()
if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit(1)
