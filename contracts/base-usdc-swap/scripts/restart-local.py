#!/usr/bin/env python3
"""Pinned Anvil full-history restart qualification on a fresh local fixture.
No native CEC, old run, public network, or private production signing state.
Full RPC evidence is retained owner-only; stdout is safe counts/hashes only.
"""
import argparse, hashlib, importlib.util, json, os, pathlib, signal, socket, subprocess, time
ROOT = pathlib.Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('localbase', ROOT/'scripts/cec-swap-base-local.py')
BASE = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(BASE)

def private_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2)+'\n'); os.chmod(path, 0o600)

def main():
    args=argparse.ArgumentParser(); args.add_argument('--shutdown-signal',choices=['TERM','INT'],default='TERM'); args=args.parse_args()
    os.umask(0o077)
    observer=ROOT/'target/debug/examples/verify_local_funding'
    if not observer.is_file(): raise BASE.LocalError('RUST_OBSERVER_BUILD_REQUIRED')
    version=subprocess.check_output(['anvil','--version'],text=True)
    if '1.3.5-stable' not in version or '9979a41b5daa5da1572d973d7ac5a3dd2afc0221' not in version:
        raise BASE.LocalError('PINNED_ANVIL_REQUIRED')
    run=ROOT/'.local/swap-base'/f'restart-{time.time_ns()}'; run.mkdir(mode=0o700)
    with socket.socket() as sock: sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    state=run/'anvil-state.json'
    # v1.3.5 loads numeric historical blocks but keeps a newly constructed
    # genesis lookup unless its original timestamp is supplied again.
    genesis_timestamp=int(time.time())
    command=['anvil','--host','127.0.0.1','--port',str(port),'--chain-id','31337','--timestamp',str(genesis_timestamp),'--state',str(state),'--state-interval','1','--preserve-historical-states','--silent']
    private_json(run/'anvil-config.json',{'chain_id':31337,'genesis_timestamp':genesis_timestamp,'command':command})
    child=None; handles=[]; stage='startup'; shutdown_exits=[]
    def start(index):
        nonlocal child
        log=(run/f'anvil-{index}.log').open('w');os.chmod(run/f'anvil-{index}.log',0o600);handles.append(log)
        child=subprocess.Popen(command,stdout=log,stderr=log,start_new_session=True)
        for _ in range(100):
            if child.poll() is not None: raise BASE.LocalError('ANVIL_START_FAILED')
            try: return BASE.Rpc(f'http://127.0.0.1:{port}')
            except BASE.LocalError: time.sleep(.05)
        raise BASE.LocalError('ANVIL_START_TIMEOUT')
    def stop():
        nonlocal child
        if child and child.poll() is None:
            child.send_signal(signal.SIGTERM if args.shutdown_signal=='TERM' else signal.SIGINT)
            try: child.wait(timeout=10)
            except subprocess.TimeoutExpired: child.kill();child.wait();raise BASE.LocalError('ANVIL_SHUTDOWN_TIMEOUT')
        if child: shutdown_exits.append(child.returncode)
        child=None
    def arr(text): return list(bytes.fromhex(text.removeprefix('0x')))
    def snapshot(rpc, manifest, funded):
        height=int(rpc.call('eth_blockNumber'),16)
        blocks=[rpc.call('eth_getBlockByNumber',[hex(n),True]) for n in range(height+1)]
        for n,block in enumerate(blocks):
            if block is None or int(block['number'],16)!=n: raise BASE.LocalError('BLOCK_HISTORY_ABSENT')
            if n and block['parentHash']!=blocks[n-1]['hash']: raise BASE.LocalError('ANCESTRY_BROKEN')
            if rpc.call('eth_getBlockByHash',[block['hash'],True])!=block: raise BASE.LocalError('HASH_LOOKUP_MISMATCH')
        transactions=[tx for block in blocks for tx in block['transactions']]
        by_hash=[rpc.call('eth_getTransactionByHash',[tx['hash']]) for tx in transactions]
        receipts=[rpc.call('eth_getTransactionReceipt',[tx['hash']]) for tx in transactions]
        if by_hash!=transactions or any(r is None for r in receipts): raise BASE.LocalError('TRANSACTION_HISTORY_ABSENT')
        logs=rpc.call('eth_getLogs',[{'address':manifest['escrow'],'fromBlock':'0x0','toBlock':hex(height)}])
        historical=[]
        for block in blocks:
            if int(block['number'],16)<funded['block_number']: continue
            pin={'blockHash':block['hash'],'requireCanonical':True}
            historical.append({'hash':block['hash'],'token_code':rpc.call('eth_getCode',[manifest['token'],pin]),'escrow_code':rpc.call('eth_getCode',[manifest['escrow'],pin]),'record':rpc.call('eth_call',[{'to':manifest['escrow'],'data':BASE.data('swaps(bytes32)',[funded['swap_id'][2:]])},pin])})
        return {'chain_id':rpc.call('eth_chainId'),'genesis':rpc.call('eth_getBlockByNumber',['earliest',True]),'blocks':blocks,'transactions':by_hash,'receipts':receipts,'logs':logs,'historical':historical}
    try:
        rpc=start(1);stage='setup'
        manifest=BASE.execute(rpc,{'action':'deploy','expected_decimals':6});a,b,c=manifest['accounts'];token=manifest['token'];escrow=manifest['escrow']
        for request in [{'action':'mint','token':token,'recipient':b,'amount':2000000},{'action':'approve','token':token,'escrow':escrow,'sender':b,'amount':2000000}]:
            if not BASE.execute(rpc,request)['success']: raise BASE.LocalError('SETUP_TRANSFER_FAILED')
        # Named public all-zero test preimage, never real/random active secret material.
        now=int(BASE.latest(rpc)['timestamp'],16);hashed=hashlib.sha256(bytes(32)).hexdigest()
        terms={'escrow':escrow,'sender':b,'recipient':a,'amount':1000000,'hashlock':hashed,'refund_at':now+600,'nonce':BASE.word(1),'offer':BASE.word(2)}
        claimed_fund=BASE.execute(rpc,{'action':'fund',**terms})
        if not claimed_fund['success'] or not BASE.execute(rpc,{'action':'claim','escrow':escrow,'sender':c,'swap_id':claimed_fund['swap_id'],'secret':'00'*32})['success']: raise BASE.LocalError('CLAIM_SETUP_FAILED')
        active_terms={**terms,'nonce':BASE.word(3)};funded=BASE.execute(rpc,{'action':'fund',**active_terms})
        if not funded['success']: raise BASE.LocalError('ACTIVE_FUNDING_FAILED')
        rpc.call('evm_mine');rpc.call('evm_mine')
        payload={'endpoint':f'127.0.0.1:{port}','identity':{'chain':31337,'token':arr(token),'escrow':arr(escrow),'token_code_hash':arr(manifest['token_runtime_keccak']),'escrow_code_hash':arr(manifest['escrow_runtime_keccak']),'implementation':None,'local_fixture':True,'expected_decimals':6},'terms':{'funder':arr(b),'recipient':arr(a),'amount':1000000,'hashlock':arr(hashed),'refund_at':active_terms['refund_at'],'nonce':arr(active_terms['nonce']),'offer':arr(active_terms['offer'])},'transaction':arr(funded['transaction'])}
        def verify(label):
            checked=subprocess.run([str(observer)],input=json.dumps(payload),text=True,capture_output=True,timeout=30)
            (run/f'observer-{label}.log').write_text(checked.stdout+checked.stderr);os.chmod(run/f'observer-{label}.log',0o600)
            if checked.returncode: raise BASE.LocalError('RESTORED_RUST_OBSERVER_REJECTED')
            result=json.loads(checked.stdout)
            if bytes(result['id']).hex()!=funded['swap_id'][2:]: raise BASE.LocalError('RESTORED_ID_MISMATCH')
            return result
        stage='original-observation';before=snapshot(rpc,manifest,funded);verify('before');private_json(run/'original-history.json',before)
        stage='shutdown';stop()
        if not state.is_file() or state.is_symlink() or state.stat().st_mode & 0o077: raise BASE.LocalError('PRIVATE_STATE_ABSENT')
        state_hash=hashlib.sha256(state.read_bytes()).hexdigest()
        # Force a different host second so a same-second restart cannot conceal
        # the default-genesis regeneration diagnosed by the initial attempt.
        time.sleep(1.2)
        if int(time.time()) <= genesis_timestamp: raise BASE.LocalError('RESTART_CLOCK_NOT_ADVANCED')
        stage='restart';rpc=start(2)
        stage='restored-observation';after=snapshot(rpc,manifest,funded);private_json(run/'restored-history.json',after)
        if after!=before:
            differences=[key for key in before if before[key]!=after[key]]
            private_json(run/'difference-classes.json',differences)
            raise BASE.LocalError('ORIGINAL_CHAIN_HISTORY_CHANGED')
        verify('after');stop()
        result={'status':'PASS','anvil':'1.3.5-stable-9979a41b5daa5da1572d973d7ac5a3dd2afc0221','shutdown_signal':args.shutdown_signal,'shutdown_exits':shutdown_exits,'flags':['--timestamp=ORIGINAL_GENESIS_TIMESTAMP','--state','--state-interval=1','--preserve-historical-states'],'restart_host_clock_advanced':True,'genesis_timestamp':genesis_timestamp,'genesis_hash':before['genesis']['hash'],'head_hash':before['blocks'][-1]['hash'],'blocks_equal':len(before['blocks']),'transaction_bodies_equal':len(before['transactions']),'receipts_equal':len(before['receipts']),'escrow_logs_equal':len(before['logs']),'blockhash_pinned_historical_snapshots_equal':len(before['historical']),'rust_funding_verifier_before_after':'PASS','state_sha256_at_restart':state_hash,'native_cec':'NOT_RUN','circle_base_finality':'NOT_RUN','private_run':str(run)}
        private_json(run/'summary.json',result);print(json.dumps(result))
    except Exception:
        result={'status':'FAIL','stage':stage,'error':'RESTART_QUALIFICATION_FAILED','shutdown_signal':args.shutdown_signal,'shutdown_exits':shutdown_exits,'private_run':str(run)}
        private_json(run/'summary.json',result);print(json.dumps(result));raise
    finally:
        if child and child.poll() is None: child.terminate();
        if child:
            try: child.wait(timeout=10)
            except subprocess.TimeoutExpired: child.kill();child.wait()
        for handle in handles: handle.close()

if __name__=='__main__':
    try: main()
    except Exception: raise SystemExit(1)
