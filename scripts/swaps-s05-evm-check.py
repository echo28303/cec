#!/usr/bin/env python3
"""Focused S05 EVM components. Synthetic native context is NOT native funding.

The real NAM adapter independently verifies actual EVM escrow state. Setup Fund
uses explicit low-level disposable accounts, never a fabricated native permit.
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
SPEC = importlib.util.spec_from_file_location('s05_local_evm', ROOT / 'scripts/cec-swap-base-local.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)


def arr(value):
    return list(bytes.fromhex(value.removeprefix('0x')))


def digest(value):
    return list(hashlib.sha256(value).digest())


def negotiation_public(seed):
    der = bytes.fromhex('302e020100300506032b657004220420') + bytes([seed]) * 32
    return list(subprocess.run(['openssl', 'pkey', '-inform', 'DER', '-pubout', '-outform', 'DER'],
                               input=der, capture_output=True, check=True).stdout[-32:])


def terms(manifest, external_refund, nonce):
    n, e = 'native-contributor', 'external-contributor'
    fee = lambda payer, amount: {'payer': payer, 'ceiling': str(amount)}
    selected = dict(genesis=arr(manifest['genesis_hash']), token=arr(manifest['token']),
                    token_code_hash=arr(manifest['token_runtime_keccak']), escrow=arr(manifest['escrow']),
                    escrow_code_hash=arr(manifest['escrow_runtime_keccak']), maximum_head_age=60, maximum_ancestry=8192)
    context = dict(nam={name: digest(('S05_COMPONENT_NO_NATIVE_FUNDS/' + name).encode())
                        for name in ('bootstrap', 'genesis', 'proof', 'policy')}, suite=1,
                   **{name: digest(('S05_COMPONENT_NO_NATIVE_FUNDS/' + name).encode())
                      for name in ('network', 'configuration', 'profile', 'engine_genesis')})
    now = int(time.time())
    value = dict(format='CEC-NAM-SWAP-TERMS-v1', protocol='whole-sha256-htlc', context=context,
                 native_asset=[161] * 32, native_atoms='250', external_atoms='1000000', external_minimum='1000000',
                 external=dict(family='evm', chain_id=31337, genesis=selected['genesis'],
                               asset=dict(kind='erc20', token=selected['token'], code_hash=selected['token_code_hash'], implementation={'kind': 'direct'}),
                               escrow=selected['escrow'], escrow_code_hash=selected['escrow_code_hash'],
                               template=arr(BASE.keccak(b'CEC-BASE-USDC-SWAP-V1'))),
                 native_identity=negotiation_public(41), external_identity=negotiation_public(42),
                 beneficiaries=dict(native_claim=[2] + [0]*31, native_refund=[3] + [0]*31,
                                    external_claim={'kind': 'evm-address', 'bytes': arr(manifest['roles']['alice'])},
                                    external_refund={'kind': 'evm-address', 'bytes': arr(manifest['roles']['bob'])}),
                 fees=dict(native_funding=fee(n, 1), native_claim=fee(e, 1), native_refund=fee(n, 1),
                           external_funding=fee(e, 10**16), external_claim=fee(n, 10**16), external_refund=fee(e, 10**16), external_withdrawal=fee(n, 0)),
                 timing=dict(quote_expiry=min(now+30, external_refund-5), last_new_exposure=min(now+30, external_refund-5), external_refund=external_refund,
                             native_refund=external_refund+180, native_clock_lag=60, external_clock_lag=60,
                             clock_uncertainty=1, max_observation_age=60, external_resolution=1, secret_observation=1,
                             native_claim=1, native_recovery=1, external_claim=1, safety_margin=1),
                 hashlock=digest(bytes(32)), nonce=list(nonce.to_bytes(32, 'big')),
                 execution_policy=digest(b'CEC-NAM-BASE-LOCAL-S05-v1\0aggregate-reset-approve-fund-revoke-failed-gas;actual-plus-max-unresolved-nonce;zero-l1;original-only'),
                 finality_policy=digest(b'CEC-BASE-FINALITY-POLICY-v1\0'+(31337).to_bytes(8, 'big')+b'\1'+(60).to_bytes(8, 'big')+(8192).to_bytes(8, 'big')),
                 asset_behavior_policy=digest(b'CEC-NAM-BASE-LOCAL-DIRECT-SIX-DECIMAL-EXACT-TRANSFER-v1\0'))
    return value, selected


class Component:
    def __init__(self, binary, directory, chain, manifest, approved, selected, role):
        self.binary, self.directory, self.chain, self.manifest = binary, directory, chain, manifest
        directory.mkdir(mode=0o700)
        BASE.private_json(directory/'approved-terms.json', approved)
        BASE.private_json(directory/'selected-policy.json', selected)
        keys = json.loads((chain.directory / 'keys.json').read_text())
        who = 'alice' if role == 'native-contributor' else 'bob'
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
        # Private logs retain exact results without ever exporting input keys.
        BASE.private_json(self.directory/f'call-{self.calls:02}.json', {'returncode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr})
        value = json.loads(result.stdout)
        if refused:
            if result.returncode != 2 or value.get('status') != 'REFUSED':
                raise BASE.LocalError('EXPECTED_COMPONENT_REFUSAL')
        elif result.returncode != 0:
            raise BASE.LocalError('COMPONENT_OPERATION_FAILED')
        return value


def fund_setup(chain, manifest, approved, created, recipient=None):
    bob = manifest['roles']['bob']
    chain.rpc.call('anvil_impersonateAccount', [bob])
    try:
        approval = BASE.execute(chain.rpc, dict(action='approve', sender=bob, token=manifest['token'], escrow=manifest['escrow'], amount=1_000_000))
        funded = BASE.execute(chain.rpc, dict(action='fund', sender=bob, escrow=manifest['escrow'],
                             recipient=recipient or manifest['roles']['alice'], amount=1_000_000,
                             hashlock=bytes(approved['hashlock']).hex(), refund_at=approved['timing']['external_refund'],
                             nonce=bytes(approved['nonce']).hex(), offer=created['terms_digest']))
        if not approval['success'] or not funded['success']:
            raise BASE.LocalError('LOW_LEVEL_COMPONENT_SETUP_FAILED')
        return {**funded, 'setup_approval': approval}
    finally:
        chain.rpc.call('anvil_stopImpersonatingAccount', [bob])


def late_component(binary, directory):
    gas = dict(gas=250_000, max_fee='2000000000', priority_fee='1000000000')
    with BASE.LocalChain(directory/'late-evm', block_time_seconds=2) as chain:
        m = chain.deploy()
        t, selected = terms(m, int(time.time())+15, 2)
        alice = Component(binary, directory/'late-alice', chain, m, t, selected, 'native-contributor')
        created = alice.call({'operation': 'create'})
        fund_setup(chain, m, t, created)
        prepared = alice.call({'operation': 'prepare', 'action': 'Claim', 'secret': [0]*32, **gas})
        assert prepared['possibly_exposed']
        assert alice.call({'operation': 'abort'})['abort']['state'] == 'ExposedRequiresProtectiveResolution'
        attempt = arr(prepared['attempt'])
        signed = alice.call({'operation': 'sign', 'attempt': attempt})
        cutoff = t['timing']['external_refund']-4
        while time.time() < cutoff:
            time.sleep(min(.25, cutoff-time.time()))
        nonce_before = chain.rpc.call('eth_getTransactionCount', [m['roles']['alice'], 'latest'])
        sign_refusal = alice.call({'operation': 'sign', 'attempt': attempt}, refused=True)
        submit_refusal = alice.call({'operation': 'submit', 'attempt': attempt}, refused=True)
        assert sign_refusal['error'] == submit_refusal['error'] == 'SWAP_UNSAFE_DEADLINE'
        status = alice.call({'operation': 'status'})
        assert status['possibly_exposed'] and status['attempts'] == [prepared['attempt']]
        assert chain.rpc.call('eth_getTransactionCount', [m['roles']['alice'], 'latest']) == nonce_before
        result = dict(sign='REFUSED', submit='REFUSED', exposure_retained=True,
                                              original_attempt=prepared['attempt'], signed_before_cutoff=signed['transaction'],
                                              no_alice_transaction=True)
    return result


def run(binary, directory):
    directory.mkdir(parents=True, mode=0o700)
    summary = dict(scope='EVM_COMPONENT_NO_NATIVE_FUNDS', native_history='NOT_RUN',
                   native_refund='REUSE_S04_RECORDED_NATIVE_EVIDENCE', low_level_funding='EXPLICIT_COMPONENT_SETUP_ONLY')
    gas = dict(gas=250_000, max_fee='2000000000', priority_fee='1000000000')
    with BASE.LocalChain(directory/'refund-evm', block_time_seconds=2) as chain:
        m = chain.deploy()
        t, selected = terms(m, int(time.time())+60, 1)
        alice = Component(binary, directory/'refund-alice', chain, m, t, selected, 'native-contributor')
        created = alice.call({'operation': 'create'})
        bob_absent = Component(binary, directory/'absent-bob', chain, m, t, selected, 'external-contributor')
        bob_absent.call({'operation': 'create'})
        bob_absent.call({'operation': 'refund', **gas}, refused=True)
        absent = bob_absent.call({'operation': 'status'})
        assert not absent['possibly_exposed'] and absent['attempts'] == []
        absent_abort = bob_absent.call({'operation': 'abort'})['abort']
        assert absent_abort['state'] == 'Absent' and not absent_abort['locally_known_exposure']
        summary['no_external_funding'] = dict(external_abort=absent_abort['state'], refund='REFUSED', attempts=0, exposure=False)
        alice.call({'operation': 'refuse_substituted_genesis'})
        def changed_payee(r):
            r['approved_terms']['beneficiaries']['external_claim']['bytes'] = arr(m['roles']['operator'])
        alice.call({'operation': 'status'}, refused=True, mutate=changed_payee)
        for name in ('token', 'escrow'):
            original = chain.rpc.call('eth_getCode', [m[name], 'latest'])
            chain.rpc.call('anvil_setCode', [m[name], '0x00'])
            alice.call({'operation': 'status'}, refused=True)
            chain.rpc.call('anvil_setCode', [m[name], original])
        summary['substituted_genesis_payee_token_code_escrow_code'] = 'REFUSED'
        funded = fund_setup(chain, m, t, created)
        assert funded['swap_id'][2:] == created['escrow_id']
        bob = Component(binary, directory/'refund-bob', chain, m, t, selected, 'external-contributor')
        bob.call({'operation': 'create'})
        bob.call({'operation': 'refund', **gas}, refused=True)
        assert not bob.call({'operation': 'status'})['possibly_exposed']
        funded_abort = bob.call({'operation': 'abort'})['abort']
        assert funded_abort['state'] == 'FundedWithoutLocallyKnownExposure' and not funded_abort['refund_mature']
        BASE.execute(chain.rpc, {'action': 'warp', 'timestamp': t['timing']['external_refund']})
        mature_abort = bob.call({'operation': 'abort'})['abort']
        assert mature_abort['state'] == 'FundedWithoutLocallyKnownExposure' and mature_abort['refund_mature']
        eth_before = int(chain.rpc.call('eth_getBalance', [m['roles']['bob'], 'latest']), 16)
        refund_plan = bob.call({'operation': 'prepare', 'action': 'Refund', 'secret': None, **gas})
        attempt = arr(refund_plan['attempt'])
        bob.call({'operation': 'sign', 'attempt': attempt})
        refunded = bob.call({'operation': 'submit', 'attempt': attempt})
        deadline = time.monotonic()+15
        while True:
            queried = bob.call({'operation': 'query', 'attempt': attempt})
            if queried['charge'] is not None:
                refunded['charge'] = queried['charge']
                break
            if time.monotonic() >= deadline:
                raise BASE.LocalError('ORIGINAL_REFUND_UNRESOLVED')
            time.sleep(.25)
        refunded['delivery'] = bob.call({'operation': 'verify_delivery', 'transaction': arr(refunded['transaction']), 'action': 'Refund'})['delivery']
        receipt = chain.rpc.call('eth_getTransactionReceipt', ['0x'+refunded['transaction']])
        paid = int(receipt['gasUsed'], 16)*int(receipt['effectiveGasPrice'], 16)
        assert receipt['status'] == '0x1' and refunded['charge']['paid'] == paid
        assert not refunded['possibly_exposed']
        assert refunded['delivery']['recipient_after']-refunded['delivery']['recipient_before'] == 1_000_000
        assert refunded['delivery']['liabilities_after'] == 0
        assert bob.call({'operation': 'abort'})['abort']['state'] == 'Refunded'
        # The deliberate maturity warp can be ahead of wall time. Reuse this
        # canonical original query for fees; Status would enter fresh scanning.
        allowance = chain.rpc.call('eth_call', [{'to': m['token'], 'data': BASE.data('allowance(address,address)', [BASE.address(m['roles']['bob']), BASE.address(m['escrow'])])}, 'latest'])
        assert int(allowance, 16) == 0
        refund_fees = next(f for f in queried['fees'] if f['class'] == 'Refund')
        assert refund_fees['actual_paid'] == paid and refund_fees['unresolved_reserved'] == 0
        assert eth_before-int(chain.rpc.call('eth_getBalance', [m['roles']['bob'], 'latest']), 16) == paid
        summary['no_disclosure_refund'] = dict(transaction=refunded['transaction'], token_refund_units=1_000_000,
                                             gas_paid_wei=paid, exposed=False, genesis=m['genesis_hash'],
                                             before_maturity=funded_abort['state'], after_maturity=mature_abort['state'], terminal='Refunded',
                                             low_level_setup_approval_gas_paid_wei=funded['setup_approval']['gas_paid_wei'],
                                             low_level_setup_fund_gas_paid_wei=funded['gas_paid_wei'])
    summary['late_first_release'] = late_component(binary, directory)
    summary['status'] = 'PASS'
    BASE.private_json(directory/'summary.json', summary)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--component-bin', required=True, type=Path)
    parser.add_argument('--directory', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    directory = args.directory or ROOT/'.local/swaps-s05-checks'/f's05-component-{time.time_ns()}'
    if directory.exists() or not directory.name.startswith('s05-component'):
        raise BASE.LocalError('FRESH_COMPONENT_DIRECTORY_REQUIRED')
    def expired(*_):
        raise BASE.LocalError('COMPONENT_300_SECOND_BUDGET_EXPIRED')
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(300)
    try:
        print(json.dumps(run(args.component_bin.resolve(strict=True), directory)))
    except Exception as error:
        if directory.is_dir():
            BASE.private_json(directory/'failure.json', dict(status='FAIL', scope='EVM_COMPONENT_NO_NATIVE_FUNDS',
                               error=str(error) if isinstance(error, BASE.LocalError) else type(error).__name__))
        raise
    finally:
        signal.alarm(0)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print(json.dumps({'status': 'FAIL', 'scope': 'EVM_COMPONENT_NO_NATIVE_FUNDS', 'error': 'COMPONENT_CHECK_FAILED'}))
        raise SystemExit(1)
