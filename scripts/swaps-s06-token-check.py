#!/usr/bin/env python3
"""Selected six/eighteen decimal current-NAM EVM components, NO native funds.

The actual adapter signs and verifies terminal delivery. Initial Fund uses
explicit low-level synthetic-native component setup, never a NativeFunding.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('s06_token_local', ROOT/'scripts/cec-swap-base-local.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)


def arr(value):
    return list(bytes.fromhex(value.removeprefix('0x')))


def digest(value):
    return list(hashlib.sha256(value).digest())


def negotiation_public(seed):
    der = bytes.fromhex('302e020100300506032b657004220420') + bytes([seed])*32
    return list(subprocess.run(['openssl', 'pkey', '-inform', 'DER', '-pubout', '-outform', 'DER'],
                              input=der, capture_output=True, check=True).stdout[-32:])


def terms(manifest, precision, amount, nonce):
    n, e = 'native-contributor', 'external-contributor'
    fee = lambda payer, amount: dict(payer=payer, ceiling=str(amount))
    selected = dict(route={'DirectToken': {'expected_decimals': precision}},
                    genesis=arr(manifest['genesis_hash']), token=arr(manifest['token']),
                    token_code_hash=arr(manifest['token_runtime_keccak']), escrow=arr(manifest['escrow']),
                    escrow_code_hash=arr(manifest['escrow_runtime_keccak']), maximum_head_age=60, maximum_ancestry=8192)
    context = dict(nam={name: digest(('S06_COMPONENT_NO_NATIVE_FUNDS/'+name).encode())
                        for name in ('bootstrap', 'genesis', 'proof', 'policy')}, suite=1,
                   **{name: digest(('S06_COMPONENT_NO_NATIVE_FUNDS/'+name).encode())
                      for name in ('network', 'configuration', 'profile', 'engine_genesis')})
    now = int(time.time())
    expiry = now+180
    value = dict(format='CEC-NAM-SWAP-TERMS-v1', protocol='whole-sha256-htlc', context=context,
                 native_asset=[161]*32, native_atoms='250', external_atoms=str(amount), external_minimum=str(amount),
                 external=dict(family='evm', chain_id=31337, genesis=selected['genesis'],
                               asset=dict(kind='erc20', token=selected['token'], code_hash=selected['token_code_hash'], implementation={'kind': 'direct'}),
                               escrow=selected['escrow'], escrow_code_hash=selected['escrow_code_hash'],
                               template=arr(BASE.keccak(b'CEC-FIXED-TOKEN-SWAP-V2'))),
                 native_identity=negotiation_public(41), external_identity=negotiation_public(42),
                 beneficiaries=dict(native_claim=[2]+[0]*31, native_refund=[3]+[0]*31,
                                    external_claim={'kind': 'evm-address', 'bytes': arr(manifest['roles']['alice'])},
                                    external_refund={'kind': 'evm-address', 'bytes': arr(manifest['roles']['bob'])}),
                 fees=dict(native_funding=fee(n, 1), native_claim=fee(e, 1), native_refund=fee(n, 1),
                           external_funding=fee(e, 10**16), external_claim=fee(n, 10**16), external_refund=fee(e, 10**16), external_withdrawal=fee(n, 0)),
                 timing=dict(quote_expiry=now+90, last_new_exposure=now+90, external_refund=expiry,
                             native_refund=expiry+180, native_clock_lag=60, external_clock_lag=60,
                             clock_uncertainty=1, max_observation_age=60, external_resolution=1, secret_observation=1,
                             native_claim=1, native_recovery=1, external_claim=1, safety_margin=1),
                 hashlock=digest(bytes(32)), nonce=list(nonce.to_bytes(32, 'big')),
                 execution_policy=digest(b'CEC-NAM-FIXED-TOKEN-LOCAL-S06-v2\0aggregate-reset-approve-fund-revoke-failed-gas;actual-plus-max-unresolved-nonce;zero-l1;original-only'),
                 finality_policy=digest(b'CEC-BASE-FINALITY-POLICY-v1\0'+(31337).to_bytes(8, 'big')+b'\1'+(60).to_bytes(8, 'big')+(8192).to_bytes(8, 'big')),
                 asset_behavior_policy=digest(b'CEC-NAM-FIXED-TOKEN-DIRECT-EXACT-TRANSFER-v2\0'+bytes([precision])))
    return value, selected


class Component:
    def __init__(self, binary, directory, chain, approved, selected, role):
        self.binary, self.directory, self.chain = binary, directory, chain
        directory.mkdir(mode=0o700)
        BASE.private_json(directory/'approved-terms.json', approved)
        BASE.private_json(directory/'selected-policy.json', selected)
        keys = json.loads((chain.directory/'keys.json').read_text())
        who = 'alice' if role == 'native-contributor' else 'bob'
        self.address = keys[who]['address']
        self.request = dict(endpoint=chain.endpoint.removeprefix('http://'), directory=str(directory/'journal'),
                            keyring=str(directory/'keyring'), selected=selected, approved_terms=approved,
                            native_negotiation_key=[41]*32, external_negotiation_key=[42]*32,
                            evm_key=arr(keys[who]['private_key']), role=role, emergency_reserve=10**15)
        self.calls = 0

    def call(self, operation, refused=False, mutate=None):
        self.calls += 1
        request = copy.deepcopy(self.request)
        request['operation'] = operation
        if mutate:
            mutate(request)
        result = subprocess.run([str(self.binary)], input=json.dumps(request), text=True, capture_output=True, timeout=45)
        BASE.private_json(self.directory/f'call-{self.calls:02}.json', dict(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr))
        value = json.loads(result.stdout)
        if refused:
            if result.returncode != 2 or value.get('status') != 'REFUSED':
                raise BASE.LocalError('EXPECTED_COMPONENT_REFUSAL')
        elif result.returncode != 0:
            raise BASE.LocalError('COMPONENT_OPERATION_FAILED')
        return value


def fund_setup(chain, m, t, created, amount):
    bob = m['roles']['bob']
    chain.rpc.call('anvil_impersonateAccount', [bob])
    try:
        approval = BASE.execute(chain.rpc, dict(action='approve', sender=bob, token=m['token'], escrow=m['escrow'], amount=amount))
        funded = BASE.execute(chain.rpc, dict(action='fund', sender=bob, escrow=m['escrow'], recipient=m['roles']['alice'],
                             amount=amount, hashlock=bytes(t['hashlock']).hex(), refund_at=t['timing']['external_refund'],
                             nonce=bytes(t['nonce']).hex(), offer=created['terms_digest']))
        assert approval['success'] and funded['success'] and funded['swap_id'][2:] == created['escrow_id']
        return dict(approval=approval, fund=funded)
    finally:
        chain.rpc.call('anvil_stopImpersonatingAccount', [bob])


def terminal(actor, action, gas):
    before = int(actor.chain.rpc.call('eth_getBalance', [actor.address, 'latest']), 16)
    prepared = actor.call(dict(operation='prepare', action=action, secret=[0]*32 if action == 'Claim' else None, **gas))
    attempt = arr(prepared['attempt'])
    actor.call(dict(operation='sign', attempt=attempt))
    submitted = actor.call(dict(operation='submit', attempt=attempt))
    deadline = time.monotonic()+15
    while True:
        queried = actor.call(dict(operation='query', attempt=attempt))
        if queried['charge'] is not None:
            break
        if time.monotonic() >= deadline:
            raise BASE.LocalError('ORIGINAL_TERMINAL_UNRESOLVED')
        time.sleep(.1)
    delivery = actor.call(dict(operation='verify_delivery', transaction=arr(submitted['transaction']), action=action))['delivery']
    receipt = actor.chain.rpc.call('eth_getTransactionReceipt', ['0x'+submitted['transaction']])
    paid = int(receipt['gasUsed'], 16)*int(receipt['effectiveGasPrice'], 16)
    assert receipt['status'] == '0x1' and int(queried['charge']['paid']) == paid
    assert int(delivery['gas_paid']) == paid
    assert before-int(actor.chain.rpc.call('eth_getBalance', [actor.address, 'latest']), 16) == paid
    return dict(transaction=submitted['transaction'], attempt=prepared['attempt'], delivery=delivery, charge=queried['charge'])


def profile(binary, directory, precision, amount):
    gas = dict(gas=250_000, max_fee='2000000000', priority_fee='1000000000')
    with BASE.LocalChain(directory/'evm') as chain:
        m = chain.deploy(expected_decimals=precision, bob_units=amount*2)
        t, selected = terms(m, precision, amount, 1)
        alice = Component(binary, directory/'claim-alice', chain, t, selected, 'native-contributor')
        created = alice.call(dict(operation='create'))
        alice.call(dict(operation='refuse_substituted_genesis'))
        for field, value in [('external_atoms', str(2**128)), ('external_atoms', str(amount+1))]:
            alice.call(dict(operation='status'), refused=True, mutate=lambda r, f=field, v=value: r['approved_terms'].__setitem__(f, v))
        alice.call(dict(operation='status'), refused=True, mutate=lambda r: r['approved_terms']['beneficiaries']['external_claim'].__setitem__('bytes', arr(m['roles']['operator'])))
        wrong = 18 if precision == 6 else 6
        wrong_t, wrong_selected = terms(m, wrong, amount, 9)
        mismatch = Component(binary, directory/'wrong-precision', chain, wrong_t, wrong_selected, 'native-contributor')
        mismatch.call(dict(operation='create'), refused=True)
        missing = lambda r: r['selected'].pop('route')
        alice.call(dict(operation='status'), refused=True, mutate=missing)
        setup_claim = fund_setup(chain, m, t, created, amount)
        checked_record = alice.call(dict(operation='inspect_record', swap=arr(created['escrow_id'])))
        assert int(checked_record['record_amount']) == amount and checked_record['record_state'] == 1
        claimed = terminal(alice, 'Claim', gas)
        assert int(claimed['delivery']['amount']) == amount
        assert int(claimed['delivery']['recipient_after'])-int(claimed['delivery']['recipient_before']) == amount
        assert int(claimed['delivery']['liabilities_after']) == 0
        assert BASE.execute(chain.rpc, dict(action='balance', token=m['token'], recipient=m['roles']['alice']))['units'] == amount
        # Separate signed negotiation and journal, same exact selected profile.
        refund_t, _ = terms(m, precision, amount, 2)
        refund_alice = Component(binary, directory/'refund-alice', chain, refund_t, selected, 'native-contributor')
        refund_created = refund_alice.call(dict(operation='create'))
        setup_refund = fund_setup(chain, m, refund_t, refund_created, amount)
        # Bob's retained nonce history starts after component-only setup sends.
        bob = Component(binary, directory/'refund-bob', chain, refund_t, selected, 'external-contributor')
        bob.call(dict(operation='create'))
        bob.call(dict(operation='prepare', action='Refund', secret=None, **gas), refused=True)
        BASE.execute(chain.rpc, dict(action='warp', timestamp=refund_t['timing']['external_refund']))
        refunded = terminal(bob, 'Refund', gas)
        assert int(refunded['delivery']['amount']) == amount
        assert int(refunded['delivery']['recipient_after'])-int(refunded['delivery']['recipient_before']) == amount
        assert int(refunded['delivery']['liabilities_after']) == 0
        assert BASE.execute(chain.rpc, dict(action='balance', token=m['token'], recipient=m['roles']['bob']))['units'] == amount
        allowance = int(chain.rpc.call('eth_call', [dict(to=m['token'], data=BASE.data('allowance(address,address)', [BASE.address(m['roles']['bob']), BASE.address(m['escrow'])])), 'latest']), 16)
        assert allowance == 0
        # ABI uint256 can store more than the selected u128 domain. A genuine
        # third EVM funding keeps the high limb; the real RPC decoder must refuse.
        operator = m['roles']['operator']
        huge = 2**128
        assert BASE.execute(chain.rpc, dict(action='mint', sender=operator, token=m['token'], recipient=m['roles']['bob'], amount=huge))['success']
        chain.rpc.call('anvil_impersonateAccount', [m['roles']['bob']])
        assert BASE.execute(chain.rpc, dict(action='approve', sender=m['roles']['bob'], token=m['token'], escrow=m['escrow'], amount=huge))['success']
        high_terms = dict(escrow=m['escrow'], sender=m['roles']['bob'], recipient=m['roles']['alice'], amount=huge,
                          hashlock=hashlib.sha256(bytes(32)).hexdigest(), refund_at=refund_t['timing']['external_refund']+300,
                          nonce=BASE.word(99), offer=BASE.word(100))
        high = BASE.execute(chain.rpc, dict(action='fund', **high_terms))
        assert high['success']
        high_refusal = alice.call(dict(operation='inspect_record', swap=arr(high['swap_id'])), refused=True)
        assert high_refusal['error'] == 'SWAP_ADAPTER_FAILURE'
        # Explicit raw record verifies the test really reached a nonzero high
        # amount limb. Retain it, then refund fixture principal to finish cleanly.
        record = BASE.execute(chain.rpc, dict(action='record', escrow=m['escrow'], swap_id=high['swap_id']))['record']
        assert int(record[2+64*2:2+64*3], 16) == huge
        BASE.execute(chain.rpc, dict(action='warp', timestamp=high_terms['refund_at']))
        assert BASE.execute(chain.rpc, dict(action='refund', sender=operator, escrow=m['escrow'], swap_id=high['swap_id']))['success']
        assert int(chain.rpc.call('eth_call', [dict(to=m['escrow'], data=BASE.data('liabilities()', [])), 'latest']), 16) == 0
        return dict(status='PASS', expected_decimals=precision, exact_atoms=str(amount), greater_than_u64=amount > 2**64-1,
                    genesis=m['genesis_hash'], token=m['token'], escrow=m['escrow'], token_runtime=m['token_runtime_keccak'], escrow_runtime=m['escrow_runtime_keccak'],
                    template=m['template_domain'], claim=claimed, refund=refunded, setup=[setup_claim, setup_refund],
                    refusals=['wrong-genesis', 'wrong-precision', 'missing-route', 'changed-payee', 'changed-value', 'greater-than-u128-terms', 'nonzero-high-ABI-amount-limb', 'early-refund'],
                    high_abi_transaction=high['transaction'], residual_allowance=allowance, liabilities=0,
                    scope='GENUINE_EVM_CURRENT_NAM_ADAPTER_COMPONENT; SYNTHETIC_NATIVE_CONTEXT; NO_NATIVE_FUNDING')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--component-bin', required=True, type=Path)
    p.add_argument('--directory', type=Path)
    args = p.parse_args()
    os.umask(0o077)
    root = args.directory or ROOT/'.local/CEC-SWAPS/S06'/f'token-component-{time.time_ns()}'
    if root.exists() or not root.name.startswith('token-component-'):
        raise BASE.LocalError('FRESH_COMPONENT_ROOT_REQUIRED')
    root.mkdir(parents=True, mode=0o700)
    def expired(*_):
        raise BASE.LocalError('TOKEN_COMPONENT_240_SECOND_BUDGET_EXPIRED')
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(240)
    try:
        result = dict(status='PASS', scope='TOKEN_PROFILE_COMPONENT_NO_NATIVE_FUNDS', profiles=[])
        for precision, amount in [(6, 1_000_000), (18, 100_000_000_000_000_000_000)]:
            directory = root/str(precision)
            directory.mkdir(mode=0o700)
            result['profiles'].append(profile(args.component_bin.resolve(strict=True), directory, precision, amount))
        BASE.private_json(root/'summary.json', result)
        print(json.dumps(dict(status=result['status'], scope=result['scope'], private_root=str(root), profiles=[dict(expected_decimals=v['expected_decimals'], exact_atoms=v['exact_atoms'], claim=v['claim']['transaction'], refund=v['refund']['transaction']) for v in result['profiles']])))
    except Exception as error:
        BASE.private_json(root/'failure.json', dict(status='FAIL', error=str(error) if isinstance(error, BASE.LocalError) else type(error).__name__))
        raise
    finally:
        signal.alarm(0)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print(json.dumps(dict(status='FAIL', scope='TOKEN_PROFILE_COMPONENT_NO_NATIVE_FUNDS', error='TOKEN_COMPONENT_FAILED')))
        raise SystemExit(1)
