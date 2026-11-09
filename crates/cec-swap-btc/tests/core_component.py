#!/usr/bin/env python3
"""Finite real-Core components with SYNTHETIC native terms, never a paid native swap.

Requires a built cec-swap-btc-tool with engine-boundary. Retains its fresh private
root and original encrypted journals; does not access an S04-S07 pair datadir.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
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
    checks=[]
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
        for name,actor,amount in [('funding',refund,'0.01010000'),('refund',refund,'0.00100000'),('claim',claim,'0.00100000'),('funding2',refund,'0.01010000'),('refund2',refund,'0.00100000')]:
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
        funding=utility(dict(op='fund-component',key=refund_key,inputs=[coin('funding')],script=script['script_pubkey'],principal_sats=1000000,fee_sats=1000))
        rpc('sendrawtransaction',[funding['tx']]);rpc('generatetoaddress',['2',address])
        principal=dict(parent=funding['tx'],vout=0)
        def intent(path,fee=1000):return dict(escrow=escrow,principal=principal,fee_coin=coin('refund' if path=='Refund' else 'claim'),destination=refund['script'] if path=='Refund' else claim['script'],fee_sats=fee,policy=dict(maximum_sats=10000,minimum_sat_vbyte=2,dust_sats=294),path=path)
        raw_refund=utility(dict(op='spend',key=refund_key,escrow=escrow,intent=intent('Refund')))
        rpc('setmocktime',[str(expiry)]);rpc('generatetoaddress',['6',address])
        need(rpc('getblockheader',[rpc('getbestblockhash')])['mediantime']==expiry,'MTP_EQUALITY_FIXTURE')
        equality=rpc('testmempoolaccept',['["'+raw_refund['tx']+'"]'])
        need(equality[0]['allowed'] is False and equality[0]['reject-reason']=='non-final','REFUND_EQUALITY_REFUSED')
        request=dict(op='component-refund',key=refund_key,policy=policy,directory=str(root/'refund-journal'),keyring=str(root/'refund-keyring'),funding_txid=funding['txid'],fee_coin=coin('refund'),fee_sats=1000)
        need(utility(dict(request,phase='prepare'),ok=False),'ENGINE_MTP_EQUALITY_REFUSED');checks.append('Core and engine Refund refuse MTP equality')
        # Equality refusal left an original journal. It is retained; the mature
        # case uses its own independently labeled component journal.
        request['directory']=str(root/'mature-refund-journal');request['keyring']=str(root/'mature-refund-keyring')
        rpc('setmocktime',[str(expiry+1)]);rpc('generatetoaddress',['6',address])
        need(rpc('getblockheader',[rpc('getbestblockhash')])['mediantime']==expiry+1,'MTP_PLUS_ONE_FIXTURE')
        prepared=utility(dict(request,phase='prepare'));attempt=prepared['attempt_id'];request['attempt_id']=attempt
        marker.touch(mode=0o600)
        sent=utility(dict(request,phase='submit'))
        need(sent['accepted_result'] is False and not marker.exists(),'ACCEPTED_RESPONSE_ACTUALLY_LOST')
        need(len(rpc('getrawmempool'))==1,'REAL_ACCEPTED_PENDING')
        original_txid=rpc('getrawmempool')[0];original_raw=rpc('getrawtransaction',[original_txid])
        pending=utility(dict(request,phase='query'))
        need(pending['charge'] is None and pending['observation']['state']=='Pending' and pending['accounting']['unresolved_reserved']==1000,'ORIGINAL_REOPEN_PENDING')
        checks.append('accepted send lost its result; exact original reopen/query remains pending')
        replaced=utility(dict(request,phase='replace',fee_sats=2000));replacement=replaced['attempt_id']
        replacement_request=dict(request,attempt_id=replacement)
        need(utility(dict(replacement_request,phase='submit'))['accepted_result'],'REAL_SAME_INPUT_RBF')
        replacement_txid=rpc('getrawmempool')[0]
        need(replacement_txid!=original_txid,'REPLACEMENT_DISTINCT')
        before=rpc('decoderawtransaction',[original_raw]);after=rpc('getrawtransaction',[replacement_txid,'true'])
        need([(i['txid'],i['vout']) for i in before['vin']]==[(i['txid'],i['vout']) for i in after['vin']] and before['vout'][0]==after['vout'][0],'RBF_EXACT_INPUTS_PRINCIPAL')
        blocks=rpc('generatetoaddress',['2',address])
        mined=utility(dict(replacement_request,phase='query'))
        need(mined['charge']['paid']==2000 and mined['accounting']['canonical_paid']==2000 and mined['accounting']['unresolved_reserved']==0,'REPLACEMENT_ACCOUNTING')
        checks.append('same-input RBF preserves exact principal; one canonical winner pays')
        rpc('invalidateblock',[blocks[0]])
        removed=utility(dict(replacement_request,phase='query'))
        need(removed['charge'] is None and removed['accounting']['canonical_paid']==0 and removed['accounting']['unresolved_reserved']==2000,'REORG_RESTORES_OBLIGATIONS')
        rpc('generateblock',[address,'["'+original_raw+'"]']);rpc('generatetoaddress',['1',address])
        original=utility(dict(request,phase='query'))
        need(original['charge']['paid']==1000 and original['accounting']['canonical_paid']==1000 and original['accounting']['unresolved_reserved']==0,'ORIGINAL_WINNER_ACCOUNTING')
        checks.append('removed winner restores reservation; original winner charges its actual fee')
        # A second independent script demonstrates loss of canonical funding
        # BEFORE disclosure, then both mature branches competing in real Core.
        # Native terms remain synthetic and no NativeFunding is fabricated.
        escrow2=dict(escrow,hash=list(hashlib.sha256(b'7'*32).digest()),expiry=expiry+60)
        script2=utility(dict(op='script',key=refund_key,escrow=escrow2))
        funding2=utility(dict(op='fund-component',key=refund_key,inputs=[coin('funding2')],script=script2['script_pubkey'],principal_sats=1000000,fee_sats=1000))
        rpc('sendrawtransaction',[funding2['tx']]);funding2_blocks=rpc('generatetoaddress',['2',address])
        policy2=dict(policy,escrow=escrow2,refund_fee_reserve=coins['refund2']['txid']+':'+str(coins['refund2']['vout']))
        observer=dict(op='component-refund',key=claim_key,role='claim',policy=policy2,directory=str(root/'claim-observer'),keyring=str(root/'claim-observer-keyring'),funding_txid=funding2['txid'])
        seen=utility(dict(observer,phase='observe-create'))
        need(not seen['preimage_known'] and not seen['possibly_exposed'] and seen['observation']['state']=='Unspent','FUNDING_CONFIRMED_BEFORE_DISCLOSURE')
        rpc('invalidateblock',[funding2_blocks[0]])
        need(utility(dict(observer,phase='track'),ok=False),'REMOVED_FUNDING_CANNOT_REQUALIFY')
        removed_funding=utility(dict(observer,phase='observe'))
        need(removed_funding['observation']['state']=='Unknown' and not removed_funding['preimage_known'] and not removed_funding['possibly_exposed'],'FUNDING_REORG_REMOVES_AUTHORITY_WITHOUT_EXPOSURE')
        rpc('reconsiderblock',[funding2_blocks[0]])
        checked=utility(dict(observer,phase='track'))
        need(checked['funding']['transaction'] is not None,'ORIGINAL_FUNDING_REQUALIFIED')
        restored=utility(dict(observer,phase='observe'))
        need(restored['observation']['state']=='Unspent' and not restored['preimage_known'] and not restored['possibly_exposed'],'ORIGINAL_FUNDING_REORG_RESTORED')
        checks.append('funding reorg before disclosure removes checked authority; original funding requalifies without secret exposure')
        rpc('setmocktime',[str(escrow2['expiry']+1)]);rpc('generatetoaddress',['6',address])
        need(rpc('getblockheader',[rpc('getbestblockhash')])['mediantime']>escrow2['expiry'],'BOTH_BRANCHES_MATURE_COMPONENT_CLOCK')
        refund2_request=dict(op='component-refund',key=refund_key,policy=policy2,directory=str(root/'competing-refund-journal'),keyring=str(root/'competing-refund-keyring'),funding_txid=funding2['txid'],fee_coin=coin('refund2'),fee_sats=1000)
        refund2_attempt=utility(dict(refund2_request,phase='prepare'))['attempt_id']
        refund2_request['attempt_id']=refund2_attempt
        refund2_sent=utility(dict(refund2_request,phase='submit'))
        need(refund2_sent['accepted_result'],'VALID_MATURE_COMPETING_REFUND_PENDING')
        refund2_txid=bytes.fromhex(refund2_sent['transaction'])[::-1].hex()
        refund_pending=utility(dict(observer,phase='observe'))
        need(refund_pending['observation']['state']=='Pending' and not refund_pending['preimage_known'] and not refund_pending['possibly_exposed'],'PENDING_REFUND_IS_NOT_SETTLED_OR_EXPOSED')
        # This is actor-branch competition, not the engine's same-branch RBF
        # operation. Both fee parents are distinct, already confirmed reserves.
        i2=dict(escrow=escrow2,principal=dict(parent=funding2['tx'],vout=0),fee_coin=coin('claim'),destination=claim['script'],fee_sats=3000,policy=dict(maximum_sats=10000,minimum_sat_vbyte=2,dust_sats=294),path='Claim')
        claimed=utility(dict(op='spend',key=claim_key,escrow=escrow2,intent=i2,secret=(b'7'*32).hex()))
        admission=rpc('testmempoolaccept',['["'+claimed['tx']+'"]'])
        need(admission[0]['allowed'],'VALID_CLAIM_COMPETES_AFTER_REFUND_MATURITY')
        rpc('sendrawtransaction',[claimed['tx']])
        mempool=rpc('getrawmempool')
        need(claimed['txid'] in mempool and refund2_txid not in mempool,'CLAIM_REPLACES_COMPETING_REFUND')
        seen=utility(dict(observer,phase='observe'))
        need(seen['preimage_known'] and seen['possibly_exposed'] and seen['observation']['state']=='Pending','PENDING_KNOWLEDGE_DURABLE')
        claimed_blocks=rpc('generatetoaddress',['2',address])
        seen=utility(dict(observer,phase='observe'))
        need(seen['observation']['state']=='Claimed','EXACT_CORE_CLAIM_DELIVERED')
        decoded=rpc('getrawtransaction',[claimed['txid'],'true'])
        need(sats(decoded['vout'][0]['value'])==1000000 and sats(decoded['vout'][1]['value'])==97000,'EXACT_PRINCIPAL_PLUS_OWN_CHANGE')
        original_funding_block=rpc('getrawtransaction',[funding2['txid'],'true'])['blockhash']
        original_funding_height=rpc('getblockheader',[original_funding_block])['height']
        canonical_spenders=[]
        for height in range(original_funding_height,rpc('getblockcount')+1):
            block=rpc('getblock',[rpc('getblockhash',[str(height)]),'2'])
            canonical_spenders.extend(transaction['txid'] for transaction in block['tx'] if any(input.get('txid')==funding2['txid'] and input.get('vout')==0 for input in transaction['vin']))
        need(canonical_spenders==[claimed['txid']],'EXACTLY_ONE_CANONICAL_PRINCIPAL_PAYOUT')
        unused_refund=rpc('gettxout',[coins['refund2']['txid'],str(coins['refund2']['vout']),'true'])
        need(unused_refund is not None and sats(unused_refund['value'])==100000,'LOSING_BOB_REFUND_RESERVE_UNSPENT')
        refund_loser=utility(dict(refund2_request,phase='query'))
        need(refund_loser['charge'] is None and refund_loser['accounting']['canonical_paid']==0 and refund_loser['observation']['state']=='Claimed','LOSING_REFUND_IS_NOT_PAID')
        checks.append('mature valid Refund remains pending; competing Claim wins exactly one full principal and leaves losing Bob fee reserve unspent')
        rpc('invalidateblock',[claimed_blocks[0]])
        seen=utility(dict(observer,phase='observe'))
        need(seen['preimage_known'] and seen['possibly_exposed'] and seen['observation']['state']=='Pending','REORG_NEVER_PRIVATIZES_SECRET')
        need(seen['observation']['observed_at']>=seen['synthetic_reveal_before'],'PROTECTIVE_OBSERVATION_AFTER_SYNTHETIC_REVEAL_CUTOFF')
        protective_observation=dict(signed_reveal_before=seen['synthetic_reveal_before'],observed_at=seen['observation']['observed_at'],scope='read-only public observation under retained synthetic terms; no native runtime authority verified')
        checks.append('real exact-principal Claim; pending/canonical/removed public secret knowledge survives reopen')
        checks.append('retained public observation works after the synthetic signed reveal cutoff; new native-backed disclosure authority is not established')
        rpc('stop');process.wait(timeout=30)
        retained=utility(dict(observer,phase='retained'))
        need(retained['preimage_known'] and retained['possibly_exposed'],'OFFLINE_RETAINED_KNOWLEDGE')
        checks.append('original encrypted knowledge reopens while Core is offline')
        result=dict(status='PASS',scope='synthetic-native real Bitcoin Core component only; no native funding or paid pair',checks=checks,core_version=network['version'],daemon_sha256=bytes(policy['bitcoind_sha256']).hex(),cli_sha256=bytes(digest(cli)).hex(),root=str(root),mocktime=True,protective_observation=protective_observation)
        (root/'result.json').write_bytes(encode(result));print(json.dumps(result))
    finally:
        if process.poll() is None:
            try:rpc('stop')
            except Exception:process.terminate()
            process.wait(timeout=30)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--tool',type=Path,required=True)
    parser.add_argument('--bitcoind',type=Path,required=True)
    parser.add_argument('--bitcoin-cli',type=Path,required=True)
    args=parser.parse_args();os.umask(0o077);run(args)
