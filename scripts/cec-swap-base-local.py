#!/usr/bin/env python3
"""Loopback-only local EVM fixture interface. Commands arrive on stdin, never argv.
Uses unlocked disposable Anvil accounts. Production wallets must use a real signer.
No raw secret-bearing calldata, receipts, exceptions or RPC responses are printed.
"""
import argparse, hashlib, json, os, pathlib, socket, subprocess, sys, time, urllib.parse, urllib.request
ROOT = pathlib.Path(__file__).resolve().parents[1]
CONTRACT = ROOT / 'contracts/base-usdc-swap'

class LocalError(Exception):
    pass

class Rpc:
    def __init__(self, url):
        p = urllib.parse.urlparse(url)
        if p.scheme != 'http' or p.hostname not in ('127.0.0.1', 'localhost', '::1') or p.username or p.password or p.query or p.fragment:
            raise LocalError('LOCAL_RPC_REQUIRED')
        self.url = url
        if int(self.call('eth_chainId'), 16) != 31337:
            raise LocalError('LOCAL_CHAIN_REQUIRED')
    def call(self, method, params=None):
        req = urllib.request.Request(self.url, data=json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params or []}).encode(), headers={'Content-Type':'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                body = json.load(response)
            if 'error' in body: raise LocalError('LOCAL_RPC_REJECTED')
            return body['result']
        except LocalError: raise
        except Exception: raise LocalError('LOCAL_RPC_UNAVAILABLE') from None
    def send(self, sender, to, data):
        tx = {'from':sender,'data':data,'gas':'0x4c4b40'}
        if to: tx['to'] = to
        digest = self.call('eth_sendTransaction', [tx])
        for _ in range(100):
            receipt = self.call('eth_getTransactionReceipt', [digest])
            if receipt:
                return {'transaction':digest, 'block_hash':receipt['blockHash'], 'block_number':int(receipt['blockNumber'],16), 'success':int(receipt['status'],16)==1, 'contract':receipt.get('contractAddress')}
            time.sleep(.05)
        raise LocalError('LOCAL_RECEIPT_TIMEOUT')

def word(n): return int(n).to_bytes(32, 'big').hex()
def address(a):
    raw = bytes.fromhex(a.removeprefix('0x'))
    if len(raw) != 20: raise LocalError('ADDRESS_LENGTH')
    return raw.hex().rjust(64, '0')
def h32(s):
    raw=bytes.fromhex(s.removeprefix('0x'))
    if len(raw)!=32: raise LocalError('WORD_LENGTH')
    return raw.hex()
def selector(signature):
    # Signature text only; secrets never enter subprocess arguments.
    return subprocess.check_output(['cast','sig',signature],text=True).strip()
def data(signature, words): return selector(signature)+''.join(words)
def artifact(name):
    path=CONTRACT/'out'/f'{name}.sol'/f'{name}.json'
    if not path.is_file(): raise LocalError('BUILD_REQUIRED')
    return json.loads(path.read_text())
def latest(rpc): return rpc.call('eth_getBlockByNumber',['latest',False])
def execute(rpc, request):
    action=request['action']; accounts=rpc.call('eth_accounts')
    sender=request.get('sender', accounts[0])
    if sender.lower() not in [a.lower() for a in accounts]: raise LocalError('UNLOCKED_LOCAL_SIGNER_REQUIRED')
    if action=='deploy':
        token=rpc.send(sender,None,artifact('TokenFixture')['bytecode']['object']+word(6))
        if not token['success']: raise LocalError('TOKEN_DEPLOY_FAILED')
        escrow=rpc.send(sender,None,artifact('BaseUsdcSwap')['bytecode']['object']+address(token['contract']))
        if not escrow['success']: raise LocalError('ESCROW_DEPLOY_FAILED')
        token_code=rpc.call('eth_getCode',[token['contract'],'latest']);escrow_code=rpc.call('eth_getCode',[escrow['contract'],'latest'])
        return {'schema':'cec-base-local-v1','chain_id':31337,'fixture':'TokenFixture-six-decimal-NOT-CIRCLE','finality':'SYNTHETIC_LOCAL_ONLY','token':token['contract'],'escrow':escrow['contract'],'token_runtime_sha256':hashlib.sha256(bytes.fromhex(token_code[2:])).hexdigest(),'escrow_runtime_sha256':hashlib.sha256(bytes.fromhex(escrow_code[2:])).hexdigest(),'token_runtime_keccak':subprocess.check_output(['cast','keccak',token_code],text=True).strip(),'escrow_runtime_keccak':subprocess.check_output(['cast','keccak',escrow_code],text=True).strip(),'token_deployment':token,'escrow_deployment':escrow,'accounts':accounts[:3]}
    if action=='mint': return rpc.send(sender,request['token'],data('mint(address,uint256)',[address(request['recipient']),word(request['amount'])]))
    if action=='approve': return rpc.send(sender,request['token'],data('approve(address,uint256)',[address(request['escrow']),word(request['amount'])]))
    if action=='fund':
        words=[address(request['recipient']),word(request['amount']),h32(request['hashlock']),word(request['refund_at']),h32(request['nonce']),h32(request['offer'])]
        iddata=data('idFor(address,address,uint256,bytes32,uint64,bytes32,bytes32)',[address(sender)]+words)
        swap=rpc.call('eth_call',[{'to':request['escrow'],'data':iddata},'latest'])
        receipt=rpc.send(sender,request['escrow'],data('fund(address,uint256,bytes32,uint64,bytes32,bytes32)',words));receipt['swap_id']=swap;return receipt
    if action=='claim': return rpc.send(sender,request['escrow'],data('claim(bytes32,bytes32)',[h32(request['swap_id']),h32(request['secret'])]))
    if action=='refund': return rpc.send(sender,request['escrow'],data('refund(bytes32)',[h32(request['swap_id'])]))
    if action=='warp':
        timestamp=int(request['timestamp']);rpc.call('evm_setNextBlockTimestamp',[timestamp]);rpc.call('evm_mine');return {'timestamp':timestamp,'finality':'SYNTHETIC_LOCAL_ONLY'}
    if action=='configure': return rpc.send(sender,request['token'],data('configure(uint8,bool)',[word(request['mode']),word(int(request['paused']))]))
    if action=='deny': return rpc.send(sender,request['token'],data('deny(address,bool)',[address(request['recipient']),word(int(request['denied']))]))
    if action=='balance': return {'units':int(rpc.call('eth_call',[{'to':request['token'],'data':data('balanceOf(address)',[address(request['recipient'])])},'latest']),16)}
    if action=='record':
        result=rpc.call('eth_call',[{'to':request['escrow'],'data':data('swaps(bytes32)',[h32(request['swap_id'])])},'latest'])
        raw=bytes.fromhex(result[2:]);return {'words':['0x'+raw[i:i+32].hex() for i in range(0,len(raw),32)],'block':latest(rpc)['hash']}
    raise LocalError('UNKNOWN_LOCAL_ACTION')

def selftest(observer=None):
    subprocess.run(['forge','build','--root',str(CONTRACT)],check=True,stdout=subprocess.DEVNULL)
    with socket.socket() as sock: sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    logdir=ROOT/'.local/swap-base';logdir.mkdir(parents=True,exist_ok=True)
    logfile=logdir/f'anvil-{time.time_ns()}.log'
    with logfile.open('w') as log:
        os.chmod(logfile,0o600)
        child=subprocess.Popen(['anvil','--host','127.0.0.1','--port',str(port),'--chain-id','31337','--silent'],stdout=log,stderr=log,start_new_session=True)
        try:
            rpc=None
            for _ in range(100):
                try:rpc=Rpc(f'http://127.0.0.1:{port}');break
                except LocalError:time.sleep(.05)
            if rpc is None:raise LocalError('ANVIL_START_FAILED')
            manifest=execute(rpc,{'action':'deploy'});a,b,c=manifest['accounts'];token=manifest['token'];escrow=manifest['escrow']
            execute(rpc,{'action':'mint','token':token,'recipient':b,'amount':2000000})
            execute(rpc,{'action':'approve','token':token,'escrow':escrow,'sender':b,'amount':2000000})
            # Private disposable fixture bytes never included in logs/results.
            secret=os.urandom(32);hashed=hashlib.sha256(secret).hexdigest();now=int(latest(rpc)['timestamp'],16)
            terms={'escrow':escrow,'sender':b,'recipient':a,'amount':1000000,'hashlock':hashed,'refund_at':now+300,'nonce':word(1),'offer':word(2)}
            funded=execute(rpc,{'action':'fund',**terms});assert funded['success']
            rust_observation='NOT_RUN'
            if observer:
                def arr(raw): return list(bytes.fromhex(raw.removeprefix('0x')))
                def codepin(addr): return arr(subprocess.check_output(['cast','keccak',rpc.call('eth_getCode',[addr,'latest'])],text=True).strip())
                payload={'endpoint':f'127.0.0.1:{port}','identity':{'chain':31337,'token':arr(token),'escrow':arr(escrow),'token_code_hash':codepin(token),'escrow_code_hash':codepin(escrow),'implementation':None,'local_fixture':True},'terms':{'funder':arr(b),'recipient':arr(a),'amount':1000000,'hashlock':arr(hashed),'refund_at':now+300,'nonce':arr(word(1)),'offer':arr(word(2))},'transaction':arr(funded['transaction'])}
                checked=subprocess.run([str(observer)],input=json.dumps(payload),text=True,capture_output=True,timeout=30)
                if checked.returncode:raise LocalError('RUST_OBSERVER_REJECTED')
                rust_observation=json.loads(checked.stdout)
                assert bytes(rust_observation['id']).hex()==funded['swap_id'][2:]
            claimed=execute(rpc,{'action':'claim' ,'escrow':escrow,'sender':c,'swap_id':funded['swap_id'],'secret':secret.hex()});assert claimed['success']
            assert execute(rpc,{'action':'balance','token':token,'recipient':a})['units']==1000000
            again=execute(rpc,{'action':'claim','escrow':escrow,'sender':c,'swap_id':funded['swap_id'],'secret':secret.hex()});assert not again['success']
            second=execute(rpc,{'action':'fund',**terms,'nonce':word(3)});assert second['success']
            execute(rpc,{'action':'warp','timestamp':now+300})
            late=execute(rpc,{'action':'claim','escrow':escrow,'sender':c,'swap_id':second['swap_id'],'secret':secret.hex()});assert not late['success']
            refunded=execute(rpc,{'action':'refund','escrow':escrow,'sender':c,'swap_id':second['swap_id']});assert refunded['success']
            assert execute(rpc,{'action':'balance','token':token,'recipient':b})['units']==1000000
            return {'status':'PASS','scope':'actual Anvil local fixture bytecode, independent unlocked accounts, fixed-payee claim/refund','manifest':manifest,'claim_funding':funded,'claim':claimed,'refund_funding':second,'refund':refunded,'canonical_circle':'NOT_RUN','base_finality':'NOT_RUN','cec_integration':'NOT_RUN','rust_observer':rust_observation}
        finally:
            child.terminate()
            try: child.wait(timeout=10)
            except subprocess.TimeoutExpired: child.kill();child.wait()

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--rpc-url',default='http://127.0.0.1:8545');parser.add_argument('--selftest',action='store_true');parser.add_argument('--rust-observer',type=pathlib.Path);args=parser.parse_args()
    try:
        result=selftest(args.rust_observer) if args.selftest else execute(Rpc(args.rpc_url),json.load(sys.stdin))
        print(json.dumps(result,sort_keys=True))
    except LocalError as error:print(json.dumps({'error':str(error)}));return 1
    except Exception:print(json.dumps({'error':'LOCAL_EXECUTION_FAILED'}));return 1
    return 0
if __name__=='__main__':sys.exit(main())
