#!/usr/bin/env python3
"""Actual independent-process Anvil preparation crash regression.
Native CEC is a labeled fixture in the test example, never settlement evidence.
Retains original encrypted state and phase logs; owned Anvil is always reaped.
"""
import argparse,importlib.util,json,os,pathlib,socket,subprocess,time
ROOT=pathlib.Path(__file__).resolve().parents[3]
SPEC=importlib.util.spec_from_file_location('localbase',ROOT/'scripts/cec-swap-base-local.py')
BASE=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(BASE)
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--confirmation-reorg-only',action='store_true');args=parser.parse_args()
    example=ROOT/'target/debug/examples/local_preparation_recovery'
    if not example.is_file():raise BASE.LocalError('RECOVERY_EXAMPLE_BUILD_REQUIRED')
    run=ROOT/'.local/swap-base'/f'review-f3-f5-{time.time_ns()}';run.mkdir(mode=0o700)
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    with (run/'anvil.log').open('w') as log:
        os.chmod(run/'anvil.log',0o600)
        child=subprocess.Popen(['anvil','--host','127.0.0.1','--port',str(port),'--chain-id','31337','--silent'],stdout=log,stderr=log,start_new_session=True)
        try:
            rpc=None
            for _ in range(100):
                try:rpc=BASE.Rpc(f'http://127.0.0.1:{port}');break
                except BASE.LocalError:time.sleep(.05)
            if rpc is None:raise BASE.LocalError('ANVIL_START_FAILED')
            manifest=BASE.execute(rpc,{'action':'deploy'});b=manifest['accounts'][1]
            BASE.execute(rpc,{'action':'mint','token':manifest['token'],'recipient':b,'amount':1000000})
            BASE.execute(rpc,{'action':'approve','token':manifest['token'],'escrow':manifest['escrow'],'sender':b,'amount':1000000})
            def arr(s):return list(bytes.fromhex(s.removeprefix('0x')))
            request={'endpoint':f'127.0.0.1:{port}','identity':{'chain':31337,'token':arr(manifest['token']),'escrow':arr(manifest['escrow']),'token_code_hash':arr(manifest['token_runtime_keccak']),'escrow_code_hash':arr(manifest['escrow_runtime_keccak']),'implementation':None,'local_fixture':True},'signer':arr(b),'directory':str(run/'journal'),'keyring':str(run/'keyring'),'prepared_digest_file':str(run/'prepared.digest'),'clock':int(BASE.latest(rpc)['timestamp'],16)}
            # Public fixture-only diagnostic; no private signing/calldata dumps.
            diagnostic_data=BASE.data('fund(address,uint256,bytes32,uint64,bytes32,bytes32)',[BASE.address('0x'+'02'*20),BASE.word(1000000),__import__('hashlib').sha256(bytes(32)).hexdigest(),BASE.word(request['clock']+300),('03'*32),('04'*32)])
            try: rpc.call('eth_estimateGas',[{'from':b,'to':manifest['escrow'],'data':diagnostic_data}]);diagnostic='ESTIMATE_OK'
            except BASE.LocalError:diagnostic='ESTIMATE_REJECTED'
            (run/'public-estimate-diagnostic.txt').write_text(diagnostic+'\n')
            original_chain_snapshot=rpc.call('evm_snapshot')
            results=[]
            for phase in ['before-sign','after-signed','before-broadcast','pending','finish']:
                started=time.monotonic();out=subprocess.run([str(example)],input=json.dumps({**request,'phase':phase}),text=True,capture_output=True,timeout=45)
                path=run/f'{phase}.log';path.write_text(out.stdout+out.stderr);os.chmod(path,0o600)
                expected=88 if phase in ['before-sign','after-signed','before-broadcast'] else 0
                results.append({'phase':phase,'exit':out.returncode,'expected_exit':expected,'seconds':time.monotonic()-started})
                if out.returncode!=expected:raise BASE.LocalError('RECOVERY_PHASE_FAILED')
                if expected==88:rpc.call('evm_mine')
            if args.confirmation_reorg_only:
                if not rpc.call('evm_revert',[original_chain_snapshot]): raise BASE.LocalError('FUNDING_REORG_FAILED')
                phase='confirmed-reorged';started=time.monotonic();out=subprocess.run([str(example)],input=json.dumps({**request,'phase':phase}),text=True,capture_output=True,timeout=45)
                path=run/f'{phase}.log';path.write_text(out.stdout+out.stderr);os.chmod(path,0o600)
                results.append({'phase':phase,'exit':out.returncode,'expected_exit':0,'seconds':time.monotonic()-started})
                if out.returncode!=0: raise BASE.LocalError('CONFIRMED_REORG_REJECTION_FAILED')
                summary={'status':'PASS','scenario':'exact durable funding payload recognized read-only after canonical acceptance, rejected before send and after actual canonical removal; corrupt payload rejected','native_cec':'FIXTURE_ONLY_NOT_INTEGRATION','canonical_circle':'NOT_RUN','base_finality':'NOT_RUN','results':results,'manifest':manifest,'private_run':str(run)}
                (run/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');os.chmod(run/'summary.json',0o600);print(json.dumps(summary));return
            # Public test-only all-zero preimage; never a production/random active secret.
            logs=rpc.call('eth_getLogs',[{'address':manifest['escrow'],'fromBlock':'0x0','toBlock':'latest'}])
            # Funding record's indexed id; no raw secret-bearing logs enter reports.
            fund_topic=subprocess.check_output(['cast','keccak','Funded(bytes32,address,address,uint256,bytes32,uint64,bytes32,bytes32)'],text=True).strip()
            funding_logs=[l for l in logs if l['topics'][0].lower()==fund_topic.lower()]
            if len(funding_logs)!=1: raise BASE.LocalError('FUNDING_DENOMINATOR')
            claim_data=BASE.data('claim(bytes32,bytes32)',[funding_logs[0]['topics'][1].removeprefix('0x'),'00'*32])
            def observed_phase(phase):
                started=time.monotonic();out=subprocess.run([str(example)],input=json.dumps({**request,'phase':phase}),text=True,capture_output=True,timeout=45)
                path=run/f'{phase}.log';path.write_text(out.stdout+out.stderr);os.chmod(path,0o600)
                results.append({'phase':phase,'exit':out.returncode,'expected_exit':0,'seconds':time.monotonic()-started})
                if out.returncode!=0: raise BASE.LocalError('PUBLIC_EVIDENCE_RECONCILE_FAILED')
            snapshot=rpc.call('evm_snapshot')
            rpc.call('evm_setAutomine',[False])
            pending=rpc.call('eth_sendTransaction',[{'from':manifest['accounts'][2],'to':manifest['escrow'],'data':claim_data,'gas':'0x7a120'}])
            observed_phase('public-pending')
            rpc.call('evm_mine')
            rpc.call('evm_setAutomine',[True])
            if rpc.call('eth_getTransactionReceipt',[pending])['status']!='0x1': raise BASE.LocalError('FIXTURE_CLAIM_FAILED')
            observed_phase('public-mined')
            if not rpc.call('evm_revert',[snapshot]): raise BASE.LocalError('FIXTURE_REORG_FAILED')
            observed_phase('public-reverted')
            # A reverted transfer still leaves independently public claim calldata.
            BASE.execute(rpc,{'action':'configure','token':manifest['token'],'mode':0,'paused':True})
            failed=rpc.call('eth_sendTransaction',[{'from':manifest['accounts'][2],'to':manifest['escrow'],'data':claim_data,'gas':'0x7a120'}])
            if rpc.call('eth_getTransactionReceipt',[failed])['status']!='0x0': raise BASE.LocalError('FIXTURE_EXPECTED_REVERT')
            observed_phase('public-failed')
            rpc.call('anvil_setCode',[manifest['token'],'0x60006000fd'])
            phase='identity-change';started=time.monotonic();out=subprocess.run([str(example)],input=json.dumps({**request,'phase':phase}),text=True,capture_output=True,timeout=45)
            path=run/f'{phase}.log';path.write_text(out.stdout+out.stderr);os.chmod(path,0o600)
            results.append({'phase':phase,'exit':out.returncode,'expected_exit':0,'seconds':time.monotonic()-started})
            if out.returncode!=0: raise BASE.LocalError('MONITOR_IDENTITY_CHANGE_FAILED')
            if not rpc.call('evm_revert',[original_chain_snapshot]): raise BASE.LocalError('FUNDING_REORG_FAILED')
            observed_phase('confirmed-reorged')
            summary={'status':'PASS','scenario':'independent process death at reserved nonce, signed-before-engine-outbox, prebroadcast-locator; pending status; exact original retry and duplicate','native_cec':'FIXTURE_ONLY_NOT_INTEGRATION','canonical_circle':'NOT_RUN','base_finality':'NOT_RUN','results':results,'manifest':manifest,'private_run':str(run)}
            (run/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');os.chmod(run/'summary.json',0o600);print(json.dumps(summary))
        except Exception:
            # Fixed class only; detailed bounded Rust stage errors remain in retained phase logs.
            print(json.dumps({'status':'FAIL','error':'RECOVERY_SCENARIO_FAILED','private_run':str(run)}));raise
        finally:
            child.terminate()
            try:child.wait(timeout=10)
            except subprocess.TimeoutExpired:child.kill();child.wait()
if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit(1)
