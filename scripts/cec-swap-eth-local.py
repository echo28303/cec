#!/usr/bin/env python3
"""Loopback native-ETH escrow fixture helper; private requests arrive on stdin.

Unlocked Anvil accounts are supported only for local fixture/deployment work.
CEC swap actors use separate encrypted software EOA keys. Public transport and
public signing are disabled. No secret-bearing calldata or raw RPC result is printed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ARTIFACT = ROOT/'contracts/native-eth-swap/artifacts/NativeEthSwap.bytecode.json'


class LocalError(Exception):
    pass


def word(value):
    if type(value) is not int or not 0 <= value < 1 << 256:
        raise LocalError('LOCAL_INTEGER_WEI_REQUIRED')
    return value.to_bytes(32,'big').hex()


def fixed(value,size):
    if not isinstance(value,str):raise LocalError('LOCAL_HEX_REQUIRED')
    try:raw=bytes.fromhex(value.removeprefix('0x'))
    except ValueError:raise LocalError('LOCAL_HEX_REQUIRED') from None
    if len(raw)!=size:raise LocalError('LOCAL_HEX_LENGTH')
    return raw.hex()


def address(value):return fixed(value,20).rjust(64,'0')
def h32(value):return fixed(value,32)


def data(signature,words):
    # Only public fixed ABI signature text reaches an external command.
    selector=subprocess.check_output(['cast','sig',signature],text=True).strip()
    return selector+''.join(words)


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,message,headers,new_url):
        raise LocalError('LOCAL_RPC_REDIRECT_REFUSED')


class Rpc:
    def __init__(self,url):
        p=urllib.parse.urlparse(url)
        if (p.scheme!='http' or p.hostname not in ('127.0.0.1','localhost','::1')
            or p.username or p.password or p.query or p.fragment or p.path not in ('','/')):
            raise LocalError('LOCAL_RPC_REQUIRED')
        self.url=url
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirects())
        if int(self.call('eth_chainId'),16)!=31337:raise LocalError('LOCAL_CHAIN_REQUIRED')

    def call(self,method,params=None):
        request=urllib.request.Request(self.url,data=json.dumps({'jsonrpc':'2.0','id':1,
            'method':method,'params':params or []}).encode(),headers={'Content-Type':'application/json'})
        try:
            with self.opener.open(request,timeout=15) as response:body=json.load(response)
            if 'error' in body:raise LocalError('LOCAL_RPC_REJECTED')
            return body['result']
        except LocalError:raise
        except urllib.error.HTTPError as error:
            if 300<=error.code<400:raise LocalError('LOCAL_RPC_REDIRECT_REFUSED') from None
            raise LocalError('LOCAL_RPC_REJECTED') from None
        except Exception:raise LocalError('LOCAL_RPC_UNAVAILABLE') from None

    def send(self,sender,to,calldata,value=0):
        tx={'from':sender,'data':calldata,'gas':'0x4c4b40','value':hex(int(word(value),16))}
        if to:address(to);tx['to']=to
        digest=self.call('eth_sendTransaction',[tx])
        for _ in range(200):
            receipt=self.call('eth_getTransactionReceipt',[digest])
            if receipt:
                block=self.call('eth_getBlockByNumber',[receipt['blockNumber'],False])
                if receipt['blockHash']!=block['hash']:raise LocalError('LOCAL_REMOVED_RECEIPT')
                return {'transaction':digest,'block_hash':receipt['blockHash'],
                    'block_number':int(receipt['blockNumber'],16),'success':receipt['status']=='0x1',
                    'contract':receipt.get('contractAddress'),'native_value_wei':str(value),
                    'gas_used':str(int(receipt['gasUsed'],16)),
                    'charged_gas_wei':str(int(receipt['gasUsed'],16)*int(receipt['effectiveGasPrice'],16))}
            time.sleep(.1)
        raise LocalError('LOCAL_RECEIPT_TIMEOUT')


def execute(rpc,request,artifact=DEFAULT_ARTIFACT):
    action=request['action'];accounts=rpc.call('eth_accounts')
    sender=request.get('sender',accounts[0])
    address(sender)
    if sender.lower() not in {a.lower() for a in accounts}:raise LocalError('UNLOCKED_LOCAL_SIGNER_REQUIRED')
    if action=='deploy':
        encoded=json.loads(Path(artifact).read_text())
        creation=encoded.get('creation') or encoded.get('bytecode',{}).get('object')
        if not isinstance(creation,str) or len(creation)<4:raise LocalError('BUILD_REQUIRED')
        deployed=rpc.send(sender,None,creation)
        if not deployed['success']:raise LocalError('ESCROW_DEPLOY_FAILED')
        code=rpc.call('eth_getCode',[deployed['contract'],'latest'])
        genesis=rpc.call('eth_getBlockByNumber',['0x0',False])
        return {'schema':'cec-eth-local-v1','asset':'NATIVE_ETH','chain_id':31337,
            'genesis':genesis['hash'],'escrow':deployed['contract'],
            'escrow_runtime_sha256':hashlib.sha256(bytes.fromhex(code[2:])).hexdigest(),
            'escrow_runtime_keccak':subprocess.check_output(['cast','keccak',code],text=True).strip(),
            'deployment':deployed,'assurance':'SYNTHETIC_LOCAL_ONLY','accounts':accounts[:3]}
    escrow=request['escrow'];address(escrow)
    if action=='fund':
        if type(request['refund_at']) is not int or not 0<=request['refund_at']<1<<64:
            raise LocalError('LOCAL_EXPIRY_REQUIRED')
        words=[address(request['recipient']),address(request['refund_recipient']),word(request['amount']),
            h32(request['hashlock']),word(request['refund_at']),h32(request['nonce']),h32(request['offer'])]
        swap=rpc.call('eth_call',[{'to':escrow,'data':data(
            'idFor(address,address,address,uint256,bytes32,uint64,bytes32,bytes32)',[address(sender)]+words)},'latest'])
        result=rpc.send(sender,escrow,data('fund(address,address,uint256,bytes32,uint64,bytes32,bytes32)',words),
                        request.get('value',request['amount']))
        result['swap_id']=swap;return result
    if action=='claim':return rpc.send(sender,escrow,data('claim(bytes32,bytes32)',[h32(request['swap_id']),h32(request['secret'])]))
    if action=='refund':return rpc.send(sender,escrow,data('refund(bytes32)',[h32(request['swap_id'])]))
    if action=='withdraw':return rpc.send(sender,escrow,data('withdraw(bytes32)',[h32(request['swap_id'])]))
    if action=='withdraw-to':return rpc.send(sender,escrow,data('withdrawTo(bytes32,address)',[h32(request['swap_id']),address(request['destination'])]))
    if action=='donate':return rpc.send(sender,escrow,'0x',request['amount'])
    if action=='warp':
        rpc.call('evm_setNextBlockTimestamp',[int(word(request['timestamp']),16)]);rpc.call('evm_mine')
        return {'timestamp':request['timestamp'],'assurance':'SYNTHETIC_LOCAL_ONLY'}
    if action=='record':
        head=rpc.call('eth_getBlockByNumber',['latest',False])
        at={'blockHash':head['hash'],'requireCanonical':True}
        def call(signature,words=[]):return rpc.call('eth_call',[{'to':escrow,'data':data(signature,words)},at])
        raw=bytes.fromhex(call('swaps(bytes32)',[h32(request['swap_id'])])[2:])
        balance=int(rpc.call('eth_getBalance',[escrow,at]),16)
        active=int(call('activeLiabilities()'),16);credits=int(call('totalCredits()'),16)
        if active+credits>balance:raise LocalError('LOCAL_ACCOUNTING')
        return {'record_words':['0x'+raw[i:i+32].hex() for i in range(0,len(raw),32)],
            'swap_credit_wei':str(int(call('credits(bytes32)',[h32(request['swap_id'])]),16)),
            'active_liabilities_wei':str(active),'total_credits_wei':str(credits),
            'contract_balance_wei':str(balance),'unallocated_donations_wei':str(balance-active-credits),
            'block_hash':head['hash'],'assurance':'SYNTHETIC_LOCAL_ONLY'}
    raise LocalError('UNKNOWN_LOCAL_ACTION')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rpc-url',default='http://127.0.0.1:8545')
    parser.add_argument('--bytecode-file',type=Path,default=DEFAULT_ARTIFACT)
    args=parser.parse_args();os.umask(0o077)
    try:
        raw=sys.stdin.buffer.read(65537)
        if len(raw)>65536:raise LocalError('LOCAL_REQUEST_BOUND')
        result=execute(Rpc(args.rpc_url),json.loads(raw),args.bytecode_file)
        print(json.dumps(result,sort_keys=True));return 0
    except LocalError as error:print(json.dumps({'error':str(error)}));return 1
    except Exception:print(json.dumps({'error':'LOCAL_EXECUTION_FAILED'}));return 1


if __name__=='__main__':sys.exit(main())
