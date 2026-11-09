#!/usr/bin/env python3
"""Read-only verifier. Never signs, submits transactions, or prints RPC URLs.
The review manifest must pin token proxy/implementation and exact escrow code hashes.
Manifest provenance is independently reviewed; this tool cannot certify Circle's source.
"""
import argparse, hashlib, json, pathlib, subprocess, sys, time, urllib.request
TOKEN='0x036cbd53842c5426634e7929541ec2318f3dcf7e'
SLOT='0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3'
ROOT=pathlib.Path(__file__).resolve().parents[1]
def keccak(code):
    return subprocess.check_output(['cast','keccak',code],text=True).strip().lower()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--rpc-url',required=True);p.add_argument('--manifest',type=pathlib.Path,required=True);args=p.parse_args()
    manifest=json.loads(args.manifest.read_text())
    def rpc(method,params=None):
        req=urllib.request.Request(args.rpc_url,data=json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params or []}).encode(),headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=20) as response: result=json.load(response)
        if 'error' in result:raise ValueError()
        return result['result']
    assert manifest['chain_id']==84532 and manifest['token'].lower()==TOKEN
    assert int(rpc('eth_chainId'),16)==84532
    source=ROOT/'src/BaseUsdcSwap.sol'
    assert hashlib.sha256(source.read_bytes()).hexdigest()==manifest['escrow_source_sha256']
    head=rpc('eth_getBlockByNumber',['finalized',False]);assert head
    assert 0<=int(time.time())-int(head['timestamp'],16)<=manifest['maximum_head_age_seconds']
    assert 0<manifest['maximum_head_age_seconds']<=86400
    at={'blockHash':head['hash'],'requireCanonical':True}
    token_code=rpc('eth_getCode',[TOKEN,at]);assert len(token_code)>2 and keccak(token_code)==manifest['token_proxy_keccak'].lower()
    slot=rpc('eth_getStorageAt',[TOKEN,SLOT,at]);assert int(slot[:26],16)==0
    impl='0x'+slot[-40:];assert impl.lower()==manifest['token_implementation'].lower() and int(impl,16)!=0
    impl_code=rpc('eth_getCode',[impl,at]);assert len(impl_code)>2 and keccak(impl_code)==manifest['token_implementation_keccak'].lower()
    assert int(rpc('eth_call',[{'to':TOKEN,'data':'0x313ce567'},at]),16)==6
    escrow=manifest['escrow'];code=rpc('eth_getCode',[escrow,at]);assert len(code)>2 and keccak(code)==manifest['escrow_keccak'].lower()
    assert '0x'+rpc('eth_call',[{'to':escrow,'data':subprocess.check_output(['cast','sig','token()'],text=True).strip()},at])[-40:]==TOKEN
    assert manifest['expected_decimals']==6
    assert int(rpc('eth_call',[{'to':escrow,'data':subprocess.check_output(['cast','sig','expectedDecimals()'],text=True).strip()},at]),16)==6
    # Compile-derived runtime with both reviewed immutables replaced, never an RPC-trusted hash.
    artifact=json.loads((ROOT/'out/BaseUsdcSwap.sol/BaseUsdcSwap.json').read_text());template=bytearray.fromhex(artifact['deployedBytecode']['object'].removeprefix('0x'))
    declarations={}
    def walk(node):
        if isinstance(node,dict):
            if node.get('nodeType')=='VariableDeclaration' and node.get('mutability')=='immutable':declarations[str(node['id'])]=node['name']
            for value in node.values():walk(value)
        elif isinstance(node,list):
            for value in node:walk(value)
    walk(artifact['ast'])
    assert set(declarations.values())=={'token','expectedDecimals'}
    references=artifact['deployedBytecode']['immutableReferences'];assert set(references)==set(declarations)
    values={'token':int(TOKEN,16),'expectedDecimals':6}
    for identity,refs in references.items():
        for r in refs:
            assert r['length']==32;template[r['start']:r['start']+32]=values[declarations[identity]].to_bytes(32,'big')
    assert code.lower()=='0x'+template.hex()
    print(json.dumps({'status':'PASS','scope':'read-only canonical identity/code snapshot','chain_id':84532,'finalized_hash':head['hash'],'finalized_number':int(head['number'],16),'deployment_or_settlement':'NOT_RUN'}))
if __name__=='__main__':
    try:main()
    except Exception:print(json.dumps({'status':'FAIL','error':'SEPOLIA_VERIFICATION_REJECTED'}));sys.exit(1)
