#!/usr/bin/env python3
"""Real local ETH/current-NAM adapter component; no authenticated native funding.

Low-level funding is explicitly fixture setup. All Claim/Refund/Withdraw attempts
use independently approved SignedTerms and the shared encrypted NAM adapter.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('eth_component_local', ROOT / 'scripts/cec-swap-base-local.py')
local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def array(value):
    return list(bytes.fromhex(value.removeprefix('0x')))


def digest(value):
    return list(hashlib.sha256(value).digest())


def public(seed):
    return list(Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def terms(manifest, index):
    t = int(time.time())
    a, b = (array(manifest['roles'][r]) for r in ('alice', 'bob'))
    selected = dict(route='NativeEth', genesis=array(manifest['genesis_hash']), token=[0]*20,
        token_code_hash=[0]*32, escrow=array(manifest['escrow']),
        escrow_code_hash=array(manifest['escrow_runtime_keccak']), maximum_head_age=60, maximum_ancestry=8192)
    context = dict(nam={k:[i]*32 for i,k in enumerate(('bootstrap','genesis','proof','policy'),1)},
        network=[5]*32,configuration=[6]*32,suite=1,profile=[7]*32,engine_genesis=[8]*32)
    fee = lambda role:dict(ceiling=str(10**16),payer=role)
    native, external = 'native-contributor', 'external-contributor'
    fees = {f'native_{k}':dict(ceiling='1',payer=external if k=='claim' else native) for k in ('funding','claim','refund')}
    fees.update(external_funding=fee(external),external_claim=fee(native),external_refund=fee(external),external_withdrawal=fee(native))
    secret = bytes([31+index])*32
    approved = dict(format='CEC-NAM-SWAP-TERMS-v1',protocol='whole-sha256-htlc',context=context,
        native_asset=[0]*32,native_atoms='40',external=dict(family='evm',chain_id=31337,
        genesis=selected['genesis'],asset=dict(kind='native-coin'),escrow=selected['escrow'],
        escrow_code_hash=selected['escrow_code_hash'],template=array(local.keccak(b'CEC-NATIVE-ETH-SWAP-V1'))),
        external_atoms=str(10**17),external_minimum=str(10**17),native_identity=public(bytes([41])*32),
        external_identity=public(bytes([42])*32),beneficiaries=dict(native_claim=[1]+[0]*31,
        native_refund=[2]+[0]*31,external_claim=dict(kind='evm-address',bytes=a),
        external_refund=dict(kind='evm-address',bytes=b)),fees=fees,
        timing=dict(quote_expiry=t+300,last_new_exposure=t+300,native_refund=t+10000,
        external_refund=t+1000,native_clock_lag=60,external_clock_lag=60,clock_uncertainty=1,
        max_observation_age=60,external_resolution=10,secret_observation=10,native_claim=10,
        native_recovery=10,external_claim=10,safety_margin=10),hashlock=digest(secret),nonce=[50+index]*32,
        execution_policy=digest(b'CEC-NAM-ETH-LOCAL-S06-v1\0gas-only-funding;claim-withdrawal-native-contributor;refund-and-withdrawal-aggregate-external-refund;actual-plus-max-unresolved-nonce;reserve-principal;original-only'),
        finality_policy=digest(b'CEC-NATIVE-ETH-FINALITY-POLICY-V1\0'+(31337).to_bytes(8,'big')+b'\1'+(60).to_bytes(8,'big')+(8192).to_bytes(8,'big')),
        asset_behavior_policy=digest(b'CEC-NAM-NATIVE-ETH-PULL-CREDIT-v1\0'))
    return selected, approved, list(secret)


class Component:
    def __init__(self, binary, root, chain, manifest, index):
        self.binary, self.root, self.chain, self.manifest = binary, root, chain, manifest
        self.selected, self.terms, self.secret = terms(manifest,index)
        self.keys = json.loads((chain.directory/'keys.json').read_text())
        self.calls = []

    def call(self, role, operation, refusal=False):
        request = dict(endpoint=self.chain.endpoint.removeprefix('http://'),directory=str(self.root/role),
            keyring=str(self.root/(role+'.key')),selected=self.selected,approved_terms=self.terms,
            native_negotiation_key=[41]*32,external_negotiation_key=[42]*32,
            evm_key=array(self.keys[role]['private_key']),role='native-contributor' if role=='alice' else 'external-contributor',
            emergency_reserve=0,operation=operation)
        p = subprocess.run([str(self.binary)],input=json.dumps(request),text=True,capture_output=True,timeout=60)
        try:
            result=json.loads(p.stdout)
        except ValueError:
            raise RuntimeError('COMPONENT_INVALID_OUTPUT') from None
        local.private_json(self.root/f'call-{len(self.calls):02d}.json',result)
        self.calls.append(result)
        require((p.returncode!=0)==refusal,'EXPECTED_REFUSAL' if refusal else 'ADAPTER_COMPONENT_FAILED')
        return result

    def create(self):
        self.root.mkdir(mode=0o700)
        self.info=self.call('alice',dict(operation='create'))

    def setup_fund(self):
        # No counterfeit NativeFunding: this setup call is outside the adapter.
        bob=self.manifest['roles']['bob']
        self.chain.rpc.call('anvil_impersonateAccount',[bob])
        try:
            w=[local.address(self.manifest['roles']['alice']),local.address(bob),local.word(int(self.terms['external_atoms'])),
               bytes(self.terms['hashlock']).hex(),local.word(self.terms['timing']['external_refund']),
               bytes(self.terms['nonce']).hex(),self.info['terms_digest']]
            tx=self.chain.rpc.call('eth_sendTransaction',[{'from':bob,'to':self.manifest['escrow'],'data':local.data('fund(address,address,uint256,bytes32,uint64,bytes32,bytes32)',w),'value':hex(int(self.terms['external_atoms'])),'gas':hex(500000)}])
            receipt=self.chain.rpc.call('eth_getTransactionReceipt',[tx])
            require(receipt and receipt['status']=='0x1','FIXTURE_FUND_FAILED')
            self.call('alice',dict(operation='verify_delivery',transaction=array(tx),action='Fund'))
        finally:
            self.chain.rpc.call('anvil_stopImpersonatingAccount',[bob])
        # Capture Bob's nonce only after explicit low-level setup funding.
        self.call('bob',dict(operation='create'))

    def prepare(self,role,action,gas=150000):
        return self.call(role,dict(operation='prepare',action=action,gas=gas,max_fee='2000000000',priority_fee='1000000000',
            secret=self.secret if action=='Claim' else None))['attempt']

    def execute(self,role,action,gas=150000):
        a=self.prepare(role,action,gas)
        tx=self.call(role,dict(operation='sign',attempt=array(a)))['transaction']
        self.call(role,dict(operation='submit',attempt=array(a)))
        q=self.call(role,dict(operation='query',attempt=array(a)))
        return a,tx,q

    def delivery(self,role,tx,action):
        return self.call(role,dict(operation='verify_delivery',transaction=array(tx),action=action))['delivery']


def run(args):
    os.umask(0o077)
    require(not args.root.exists(),'FRESH_COMPONENT_ROOT_REQUIRED')
    args.root.mkdir(mode=0o700,parents=True)
    with local.LocalChain(args.root/'evm') as chain:
        manifest=chain.deploy_eth()
        c=Component(args.binary,args.root/'claim',chain,manifest,0);c.create();c.setup_fund()
        c.call('bob',dict(operation='prepare',action='Withdraw',gas=150000,max_fee='2000000000',priority_fee='1000000000',secret=None),refusal=True)
        _,claim,q=c.execute('alice','Claim');require(q['charge']['success'],'CLAIM_CREDIT_FAILED')
        require(not c.delivery('alice',claim,'Claim')['delivered'],'CREDIT_IS_NOT_DELIVERY')
        require(c.call('alice',dict(operation='credit'))['credit']['credit']==str(10**17),'MISSING_UNPAID_CREDIT')
        _,failed,q=c.execute('alice','Withdraw',25000);require(not q['charge']['success'],'EXPECTED_FAILED_WITHDRAWAL')
        require(c.call('alice',dict(operation='credit'))['credit']['credit']==str(10**17),'FAILED_WITHDRAWAL_LOST_CREDIT')
        c.call('bob',dict(operation='prepare',action='Withdraw',gas=150000,max_fee='2000000000',priority_fee='1000000000',secret=None),refusal=True)
        chain.rpc.call('evm_setAutomine',[False])
        a=c.prepare('alice','Withdraw');tx=c.call('alice',dict(operation='sign',attempt=array(a)))['transaction']
        c.call('alice',dict(operation='submit',attempt=array(a)))
        require(c.call('alice',dict(operation='query',attempt=array(a)))['charge'] is None,'EXPECTED_ORIGINAL_UNKNOWN')
        c.call('alice',dict(operation='prepare',action='Withdraw',gas=150000,max_fee='2000000000',priority_fee='1000000000',secret=None),refusal=True)
        chain.rpc.call('evm_mine');chain.rpc.call('evm_setAutomine',[True])
        require(c.call('alice',dict(operation='query',attempt=array(a)))['charge']['success'],'ORIGINAL_WITHDRAWAL_NOT_RESOLVED')
        require(c.delivery('alice',tx,'Withdraw')['delivered'],'CLAIM_ETH_NOT_DELIVERED')
        require(c.call('alice',dict(operation='credit'))['credit']['credit']=='0','PAID_CREDIT_NOT_ZERO')
        r=Component(args.binary,args.root/'refund',chain,manifest,1);r.create();r.setup_fund()
        chain.rpc.call('evm_setNextBlockTimestamp',[r.terms['timing']['external_refund']]);chain.rpc.call('evm_mine')
        _,refund,q=r.execute('bob','Refund');require(q['charge']['success'],'REFUND_CREDIT_FAILED')
        require(not r.delivery('bob',refund,'Refund')['delivered'],'REFUND_CREDIT_IS_NOT_DELIVERY')
        _,refund_withdraw,q=r.execute('bob','Withdraw');require(q['charge']['success'],'REFUND_WITHDRAWAL_FAILED')
        require(r.delivery('bob',refund_withdraw,'Withdraw')['delivered'],'REFUND_ETH_NOT_DELIVERED')
        status=r.call('bob',dict(operation='status'))
        fees={a['class']:a for a in status['fees']}
        require(int(fees['Refund']['actual_paid'])>0 and fees['Withdrawal']['actual_paid']=='0','REFUND_WITHDRAWAL_FEE_ROLE')
        final=r.call('bob',dict(operation='credit'))['credit']
        require(final['credit']=='0' and final['accounting']['active_liabilities']=='0' and final['accounting']['unpaid_credits']=='0','FINAL_ETH_LIABILITIES')
        result=dict(status='PASS',scope='REAL_EVM_CURRENT_NAM_COMPONENT_NO_NATIVE_FUNDING',
            claim_transaction=claim,failed_withdrawal=failed,original_interrupted_withdrawal=tx,
            refund_transaction=refund,refund_withdrawal=refund_withdraw,
            refund_fees=fees,final_accounting=final['accounting'],deployment=manifest)
        local.private_json(args.root/'result.json',result)
    print(json.dumps(dict(status='PASS',scope='REAL_EVM_CURRENT_NAM_COMPONENT_NO_NATIVE_FUNDING',result=str(args.root/'result.json'))))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',type=Path,required=True)
    parser.add_argument('--root',type=Path,required=True)
    run(parser.parse_args())
