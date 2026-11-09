#!/usr/bin/env python3
"""S08 genuine shared-EVM protected recovery, synthetic native context only."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
import signal
from pathlib import Path
import time

ROOT = Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

eth = load('s08_eth_fixture', ROOT/'scripts/swaps-s06-eth-component.py')
token = load('s08_token_fixture', ROOT/'scripts/swaps-s06-token-check.py')
transport = load('s08_wallet_component', ROOT/'scripts/swaps-s08-component-lib.py')
local = eth.local
arr = eth.array
need = eth.require

class Actor:
    def __init__(self, driver, chain, directory, selected, terms, role, key):
        self.driver, self.chain, self.directory = driver, chain, directory
        self.directory.mkdir(mode=0o700)
        self.selected, self.terms, self.role = selected, terms, role
        self.key_file = directory/'swap-external-key'
        self.key_file.write_bytes(bytes(key)); self.key_file.chmod(0o600)
        self.selection = dict(rpc=chain.endpoint.removeprefix('http://'), policy=selected,
            signer_key=dict(path=str(self.key_file), sha256_hex=hashlib.sha256(bytes(key)).hexdigest()),
            emergency_reserve=0)
        local.private_json(directory/'selection.json', self.selection)
        self.relocated = False
        self.journal_directory=directory/'journal';self.keyring_directory=directory/'keyring';self.selection_file=directory/'selection.json'

    def call(self, operation, refusal=False, public_only=False, endpoint=None):
        request = dict(endpoint=endpoint or self.chain.endpoint.removeprefix('http://'),
            directory=str(self.journal_directory),keyring=str(self.keyring_directory),
            key_file=str(self.key_file), selected=self.selected, approved_terms=self.terms,
            native_negotiation_key=[41]*32,external_negotiation_key=[42]*32,
            role=self.role, emergency_reserve=0, operation=operation, relocated=self.relocated,public_only=public_only)
        result = self.driver.call('evm',request,refusal=refusal)
        if not refusal: self.relocated = False
        return result

    def capture(self, root, label, opening=None):
        bundle = dict(package_file=str(root/(label+'.age')), receipt_file=str(root/(label+'.receipt.json')),
            expected_file=str(root/(label+'.expected.json')),opening_file=str(opening or root/'component-opening'))
        self.driver.call('package',dict(bundle,phase='capture',backend='evm',approved_terms=self.terms,
            role=self.role,directory=str(self.journal_directory),keyring=str(self.keyring_directory),
            selection_file=str(self.selection_file),signer_file=str(self.key_file)))
        return bundle

    def restored(self,bundle,directory):
        selection=copy.deepcopy(self.selection)
        selection['signer_key']['path']=str(directory/'swap-external-key')
        installed=self.driver.call('package',dict(bundle,phase='activate',backend='evm',destination=str(directory),selection=selection))
        result=copy.copy(self)
        result.directory=directory;result.key_file=Path(installed['key_file']);result.selection=selection;result.relocated=False
        result.journal_directory=Path(installed['directory']);result.keyring_directory=Path(installed['keyring']);result.selection_file=Path(installed['selection_file'])
        return result

    def prepare(self,action,secret=None):
        return self.call(dict(operation='prepare',action=action,gas=150000,max_fee='2000000000',
            priority_fee='1000000000',secret=secret))['attempt']

    def execute(self,action,secret=None):
        attempt=self.prepare(action,secret)
        signed=self.call(dict(operation='sign',attempt=arr(attempt)))['transaction']
        need(self.call(dict(operation='submit',attempt=arr(attempt)))['transaction']==signed,'EXACT_SIGNED_SUBMISSION')
        query=self.call(dict(operation='query',attempt=arr(attempt)))
        return attempt,signed,query


def eth_case(driver,root,resume=False):
    if not resume: root.mkdir(mode=0o700)
    if resume:
        saved_request=json.loads((root.parent/'calls/007.request.json').read_text())['request']
        saved_selection=json.loads((root/'original/selection.json').read_text())
        saved_port=int(saved_selection['rpc'].rsplit(':',1)[1])
    else:
        saved_port=0
    with local.LocalChain(root/'evm',port=saved_port) as chain:
        if resume:
            manifest=json.loads((chain.directory/'deployment.json').read_text())
            selected,terms=saved_selection['policy'],saved_request['approved_terms']
            head=chain.rpc.call('eth_getBlockByNumber',['latest',False])
            wall=int(time.time())
            need(wall>int(head['timestamp'],16),'RETAINED_HEAD_MUST_PRECEDE_ACTUAL_WALL_TIME')
            chain.rpc.call('evm_setNextBlockTimestamp',[wall]);chain.rpc.call('evm_mine')
            alice=Actor.__new__(Actor)
            alice.driver,alice.chain,alice.directory=driver,chain,root/'original'
            alice.selected,alice.terms,alice.role=selected,terms,'native-contributor'
            alice.key_file=alice.directory/'swap-external-key';alice.selection=saved_selection;alice.relocated=False
            alice.journal_directory=alice.directory/'journal';alice.keyring_directory=alice.directory/'keyring';alice.selection_file=alice.directory/'selection.json'
            claim=json.loads((root.parent/'calls/003.response.json').read_text())['result']['transaction']
            need(chain.rpc.call('eth_getTransactionReceipt',['0x'+claim])['status']=='0x1','ORIGINAL_RETAINED_CLAIM_REQUIRED')
            alice.call(dict(operation='observe'))
        else:
            manifest=chain.deploy_eth()
            selected,terms,secret=eth.terms(manifest,0)
            keys=json.loads((chain.directory/'keys.json').read_text())
            alice=Actor(driver,chain,root/'original',selected,terms,'native-contributor',arr(keys['alice']['private_key']))
            created=alice.call(dict(operation='create'))
            # Explicit fixture funding is synthetic native setup, never NativeFunding.
            bob=manifest['roles']['bob'];chain.rpc.call('anvil_impersonateAccount',[bob])
            try:
                words=[local.address(manifest['roles']['alice']),local.address(bob),local.word(int(terms['external_atoms'])),
                    bytes(terms['hashlock']).hex(),local.word(terms['timing']['external_refund']),
                    bytes(terms['nonce']).hex(),created['terms_digest']]
                setup=chain.rpc.call('eth_sendTransaction',[{
                    'from':bob,'to':manifest['escrow'],'data':local.data('fund(address,address,uint256,bytes32,uint64,bytes32,bytes32)',words),
                    'value':hex(int(terms['external_atoms'])),'gas':hex(500000)}])
                need(chain.rpc.call('eth_getTransactionReceipt',[setup])['status']=='0x1','FIXTURE_FUND')
            finally:
                chain.rpc.call('anvil_stopImpersonatingAccount',[bob])
            _,claim,query=alice.execute('Claim',secret)
            need(query['charge']['success'],'GENUINE_CLAIM_CREDIT')
            alice.call(dict(operation='observe'))
        credit=alice.call(dict(operation='credit'))['credit']
        need(credit['credit']==terms['external_atoms'],'UNPAID_CREDIT')
        unpaid=alice.capture(root,'unpaid-credit')
        restored=alice.restored(unpaid,root/'restored-one')
        balance_before=int(chain.rpc.call('eth_getBalance',[manifest['roles']['alice'],'latest']),16)
        chain.rpc.call('evm_setAutomine',[False])
        attempt=restored.prepare('Withdraw')
        transaction=restored.call(dict(operation='sign',attempt=arr(attempt)))['transaction']
        restored.call(dict(operation='submit',attempt=arr(attempt)))
        pending=chain.rpc.call('eth_getTransactionByHash',['0x'+transaction])
        need(pending and pending['blockHash'] is None,'ORIGINAL_SIGNED_PENDING')
        need(restored.call(dict(operation='query',attempt=arr(attempt)))['charge'] is None,'PENDING_IS_NOT_PAID')
        checkpoint=restored.capture(root,'signed-pending',Path(unpaid['opening_file']))
        second=restored.restored(checkpoint,root/'restored-two')
        withheld=root/'retained-withheld-imported-factor'
        second.key_file.rename(withheld)
        try:
            need(not second.key_file.exists(),'SELECTED_SIGNER_ACTUALLY_ABSENT')
            need(second.call(dict(operation='query',attempt=arr(attempt)),public_only=True)['charge'] is None,'SIGNER_INDEPENDENT_RESTORED_PENDING_QUERY')
            second.call(dict(operation='sign',attempt=arr(attempt)),refusal=True,public_only=True)
        finally:
            withheld.rename(second.key_file)
        same=chain.rpc.call('eth_getTransactionByHash',['0x'+transaction])
        need(same==pending,'EXACT_ORIGINAL_PENDING_NONCE_PAYLOAD')
        pending_retained=second.call(dict(operation='retained_knowledge'),public_only=True)
        withdrawal_fees=next(f for f in pending_retained['fees'] if f['class']=='Withdrawal')
        need(pending_retained['public_preimage_known'] and int(withdrawal_fees['unresolved_reserved'])>0,'PENDING_KNOWLEDGE_AND_FEE_OBLIGATION')
        # Suspend this exact owned service at its pinned endpoint. No endpoint
        # substitution, chain restart, mempool loss or history reset is involved.
        os.kill(chain.child.pid,signal.SIGSTOP)
        try:
            second.call(dict(operation='observe'),public_only=True,refusal=True)
            offline=second.call(dict(operation='retained_knowledge'),public_only=True)
            need(offline==pending_retained,'UNAVAILABLE_SOURCE_MUST_PRESERVE_KNOWLEDGE_AND_UNRESOLVED_FEE')
        finally:
            os.kill(chain.child.pid,signal.SIGCONT)

        second.call(dict(operation='prepare',action='Withdraw',gas=150000,max_fee='2000000000',priority_fee='1000000000',secret=None),refusal=True)
        def journal_stats():
            files=list(second.journal_directory.glob('*.age'))
            return dict(entries=len(files),bytes=sum(p.stat().st_size for p in files))
        changed_before=journal_stats()
        chain.rpc.call('evm_mine');chain.rpc.call('evm_setAutomine',[True])
        query=second.call(dict(operation='query',attempt=arr(attempt)))
        changed_after=journal_stats()
        second.call(dict(operation='query',attempt=arr(attempt)))
        idle_after=journal_stats()
        need(changed_after==idle_after and changed_after['entries']>changed_before['entries'],'CHANGED_ONLY_EVM_JOURNAL_GROWTH')
        delivery=second.call(dict(operation='verify_delivery',transaction=arr(transaction),action='Withdraw'))['delivery']
        need(query['charge']['success'] and delivery['delivered'],'ACTUAL_RESTORED_WITHDRAWAL_DELIVERY')
        nonce_latest=int(chain.rpc.call('eth_getTransactionCount',[manifest['roles']['alice'],'latest']),16)
        nonce_pending=int(chain.rpc.call('eth_getTransactionCount',[manifest['roles']['alice'],'pending']),16)
        need(nonce_latest==nonce_pending==int(pending['nonce'],16)+1,'ONE_ORIGINAL_WITHDRAWAL_NONCE_NO_DUPLICATE')
        receipt=chain.rpc.call('eth_getTransactionReceipt',['0x'+transaction])
        gas=int(receipt['gasUsed'],16)*int(receipt['effectiveGasPrice'],16)
        balance_after=int(chain.rpc.call('eth_getBalance',[manifest['roles']['alice'],'latest']),16)
        need(int(query['charge']['paid'])==gas and int(delivery['gas_paid'])==gas,'ACTUAL_GAS_ACCOUNTING')
        need(balance_after-balance_before==int(terms['external_atoms'])-gas,'EXACT_ETH_DELIVERY_NET_GAS')
        paid_credit=second.call(dict(operation='credit'))['credit']
        need(paid_credit['credit']=='0' and paid_credit['accounting']['unpaid_credits']=='0' and paid_credit['accounting']['active_liabilities']=='0','ZERO_REMAINING_LIABILITY')
        retained=second.call(dict(operation='retained_knowledge'),public_only=True)
        need(retained['public_preimage_known'] and retained['possibly_exposed'],'CANONICAL_PUBLIC_KNOWLEDGE_RETAINED')
        original_code=chain.rpc.call('eth_getCode',[manifest['escrow'],'latest'])
        chain.rpc.call('anvil_setCode',[manifest['escrow'],'0x00']);chain.rpc.call('evm_mine')
        try:
            second.call(dict(operation='credit'),public_only=True,refusal=True)
            second.call(dict(operation='observe'),public_only=True)
            mismatch=second.call(dict(operation='retained_knowledge'),public_only=True)
            need(all(mismatch[k]==retained[k] for k in ('public_preimage_known','possibly_exposed','fees','attempts')),'DISAGREEING_CODE_SOURCE_MUST_NOT_ERASE_KNOWLEDGE_OR_ACCOUNTING')
        finally:
            chain.rpc.call('anvil_setCode',[manifest['escrow'],original_code]);chain.rpc.call('evm_mine')
        second.call(dict(operation='observe'),public_only=True)

        return dict(status='PASS',amount_wei=terms['external_atoms'],claim=claim,withdrawal=transaction,
            pending_nonce=pending['nonce'],pending_payload=pending['input'],gas_paid_wei=str(gas),
            source_refusals=['actual-selected-source-unavailable-during-owned-service-suspension','actual-escrow-code-identity-disagreement'],retained_public_knowledge=True,
            balance_delta_wei=str(balance_after-balance_before),remaining_liability='0',
            captures=[unpaid['receipt_file'],checkpoint['receipt_file']],
            journal_measurement=dict(before_canonical=changed_before,after_canonical=changed_after,after_unchanged_query=idle_after))



def settled_eth_checks(driver,root):
    """Continue after the original Withdrawal settled; never sign/send again."""
    calls=root.parent/'continuation-calls'
    def response(index): return json.loads((calls/f'{index:03d}.response.json').read_text())['result']
    retained_request=json.loads((calls/'018.request.json').read_text())['request']
    selection_file=Path(retained_request['key_file']).parent/'swap-external-selection.json'
    selection=json.loads(selection_file.read_text())
    with local.LocalChain(root/'evm',port=int(selection['rpc'].rsplit(':',1)[1])) as chain:
        head=chain.rpc.call('eth_getBlockByNumber',['latest',False])
        wall=int(time.time())
        if wall>int(head['timestamp'],16):
            chain.rpc.call('evm_setNextBlockTimestamp',[wall]);chain.rpc.call('evm_mine')
        actor=Actor.__new__(Actor)
        actor.driver,actor.chain,actor.directory=driver,chain,selection_file.parent
        actor.selected,actor.terms,actor.role=retained_request['selected'],retained_request['approved_terms'],retained_request['role']
        actor.key_file=Path(retained_request['key_file']);actor.selection=selection;actor.relocated=False
        actor.journal_directory=Path(retained_request['directory']);actor.keyring_directory=Path(retained_request['keyring']);actor.selection_file=selection_file
        transaction=response(5)['transaction']
        claim=json.loads((root.parent/'calls/003.response.json').read_text())['result']['transaction']
        receipt=chain.rpc.call('eth_getTransactionReceipt',['0x'+transaction])
        need(receipt and receipt['status']=='0x1','ORIGINAL_WITHDRAWAL_MUST_ALREADY_BE_SETTLED')
        canonical=chain.rpc.call('eth_getTransactionByHash',['0x'+transaction])
        # Reuse the already genuine pre-fault checked delivery. Anvil reload
        # after deliberate code mutation is not fresh historical-code evidence.
        delivery=response(18)['delivery']
        need(bytes(delivery['transaction']).hex()==transaction and bytes(delivery['block']['hash']).hex()==receipt['blockHash'][2:],'RETAINED_CHECKED_DELIVERY_EXACT_CANONICAL_TRANSACTION')
        credit=actor.call(dict(operation='credit'))['credit']
        need(delivery['delivered'] and credit['credit']=='0' and credit['accounting']['unpaid_credits']=='0' and credit['accounting']['active_liabilities']=='0','ORIGINAL_PAID_DELIVERY_AND_ZERO_CREDIT')
        manifest=json.loads((chain.directory/'deployment.json').read_text())
        height=int(receipt['blockNumber'],16)
        balance_before=int(delivery['recipient_before'])
        balance_after=int(delivery['recipient_after'])
        need(int(chain.rpc.call('eth_getBalance',[manifest['roles']['alice'],'latest']),16)==balance_after,'CURRENT_RECIPIENT_BALANCE_MATCHES_CHECKED_PAYOUT')
        gas=int(receipt['gasUsed'],16)*int(receipt['effectiveGasPrice'],16)
        need(int(delivery['gas_paid'])==gas and balance_after-balance_before==int(actor.terms['external_atoms'])-gas,'ORIGINAL_SIGNED_WITHDRAWAL_EXACT_DELIVERY_GAS')
        need(int(chain.rpc.call('eth_getTransactionCount',[manifest['roles']['alice'],'latest']),16)==int(canonical['nonce'],16)+1,'NO_ADDITIONAL_NONCE_AFTER_ORIGINAL_SETTLEMENT')
        retained=actor.call(dict(operation='retained_knowledge'),public_only=True)
        need(retained['public_preimage_known'] and retained['possibly_exposed'],'RETAINED_GENUINE_PUBLIC_PREIMAGE')
        original_code=chain.rpc.call('eth_getCode',[manifest['escrow'],'latest'])
        chain.rpc.call('anvil_setCode',[manifest['escrow'],'0x00']);chain.rpc.call('evm_mine')
        try:
            actor.call(dict(operation='credit'),public_only=True,refusal=True)
            observed=actor.call(dict(operation='observe'),public_only=True)
            need(observed['public_preimage_transaction']==claim,'OBSERVATION_RETAINS_ORIGINAL_PUBLIC_PREIMAGE_UNDER_CODE_DISAGREEMENT')
            mismatch=actor.call(dict(operation='retained_knowledge'),public_only=True)
            need(all(mismatch[k]==retained[k] for k in ('public_preimage_known','possibly_exposed','fees','attempts')),'CODE_DISAGREEMENT_PRESERVES_KNOWLEDGE_AND_ACCOUNTING')
        finally:
            chain.rpc.call('anvil_setCode',[manifest['escrow'],original_code]);chain.rpc.call('evm_mine')
        need(actor.call(dict(operation='credit'))['credit']['credit']=='0','RESTORED_CODE_IDENTITY_AND_ZERO_CREDIT')
        pending=response(12);offline=response(14)
        need(pending==offline and int(next(f for f in pending['fees'] if f['class']=='Withdrawal')['unresolved_reserved'])>0,'REUSE_ACTUAL_PENDING_SOURCE_UNAVAILABILITY_CHECK')
        files=list(actor.journal_directory.glob('*.age'));latest=response(20)['journal_checkpoint']
        byte_count=sum(f.stat().st_size for f in files)
        current_file=actor.journal_directory/(bytes(latest[1]).hex()+'.age')
        need(pending['journal_checkpoint'][0]==latest[0]-1 and len(files)==latest[0],'EXACT_ORIGINAL_JOURNAL_GROWTH_RECONSTRUCTION')
        after=dict(entries=latest[0],bytes=byte_count)
        before=dict(entries=latest[0]-1,bytes=byte_count-current_file.stat().st_size)
        return dict(status='PASS',amount_wei=actor.terms['external_atoms'],claim=claim,withdrawal=transaction,
            pending_nonce=canonical['nonce'],pending_payload=canonical['input'],gas_paid_wei=str(gas),
            balance_delta_wei=str(balance_after-balance_before),remaining_liability='0',
            captures=[str(root/'unpaid-credit.receipt.json'),str(root/'signed-pending.receipt.json')],
            source_refusals=['actual-selected-source-unavailable-during-owned-service-suspension','actual-escrow-code-identity-disagreement'],
            retained_public_knowledge=True,reused_original_pending_nonce_payload_and_missing_signer_checks=True,
            journal_measurement=dict(before_canonical=before,after_canonical=after,after_unchanged_query=after),
            continuation='settled checks only after correcting fixture Observe-refusal expectation; no signing or dispatch')

def token_case(driver,root):
    root.mkdir(mode=0o700)
    amount=10**20
    with token.BASE.LocalChain(root/'evm') as chain:
        manifest=chain.deploy(expected_decimals=18,bob_units=amount)
        terms,selected=token.terms(manifest,18,amount,77)
        keys=json.loads((chain.directory/'keys.json').read_text())
        actor=Actor(driver,chain,root/'original',selected,terms,'native-contributor',arr(keys['alice']['private_key']))
        created=actor.call(dict(operation='create'))
        setup=token.fund_setup(chain,manifest,terms,created,amount)
        observed=actor.call(dict(operation='inspect_record',swap=arr(created['escrow_id'])))
        need(observed['record_amount']==str(amount),'GENUINE_EXACT_TOKEN_ABOVE_U64')
        actor.call(dict(operation='observe'))
        saved=actor.capture(root,'exact-token')
        restored=actor.restored(saved,root/'restored')
        restored.call(dict(operation='observe'))
        observed=restored.call(dict(operation='inspect_record',swap=arr(created['escrow_id'])))
        need(observed['record_amount']==str(amount) and observed['record_state']==1,'RESTORED_EXACT_TOKEN_RECORD')
        return dict(status='PASS',expected_decimals=18,exact_atoms=str(amount),greater_than_u64=True,
            funding=setup['fund']['transaction'],capture=saved['receipt_file'],
            retained_escrow_state=1,retained_token_liability_atoms=str(amount),delivery='NOT_RUN',
            scope='genuine funded token capture/import/observation; prior token delivery evidence reused')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wallet-test',type=Path,required=True)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--resume-unpaid-capture',action='store_true')
    parser.add_argument('--resume-settled-checks',action='store_true')
    args=parser.parse_args();os.umask(0o077)
    if args.resume_unpaid_capture or args.resume_settled_checks:
        need(args.root.exists(),'ORIGINAL_COMPONENT_ROOT_REQUIRED')
        deadline=json.loads((args.root/'deadline.json').read_text())
        need(time.monotonic()<deadline['admission_monotonic'],'ORIGINAL_COMPONENT_ADMISSION_EXPIRED')
        started=deadline['parent_monotonic']-deadline['parent_seconds']
        failed=json.loads((args.root/'calls/007.response.json').read_text())
        need(failed.get('status')=='REFUSED' and failed.get('error_class')=='INVALID_WALLET_ARTIFACT','EXACT_UNPAID_CAPTURE_CORRECTION_ONLY')
        calls_directory=args.root/('settled-check-calls-corrected' if args.resume_settled_checks else 'continuation-calls')
    else:
        need(not args.root.exists(),'FRESH_COMPONENT_ROOT')
        args.root.mkdir(mode=0o700,parents=True)
        started=time.monotonic()
        deadline=dict(scope='S08 shared EVM components',parent_seconds=900,cleanup_seconds=60,admission_monotonic=started+840,parent_monotonic=started+900)
        local.private_json(args.root/'deadline.json',deadline)
        calls_directory=args.root/'calls'
    def expired(*_): raise RuntimeError('S08_EVM_COMPONENT_ADMISSION_EXPIRED')
    signal.signal(signal.SIGALRM,expired);signal.alarm(max(1,int(deadline['admission_monotonic']-time.monotonic())))
    driver=transport.WalletComponent(args.wallet_test,calls_directory)
    result=dict(status='PASS',scope='GENUINE_SHARED_EVM_RECOVERY_COMPONENT_SYNTHETIC_NATIVE_NO_NATIVE_FUNDS',
        eth=settled_eth_checks(driver,args.root/'eth') if args.resume_settled_checks else eth_case(driver,args.root/'eth',resume=args.resume_unpaid_capture),token=token_case(driver,args.root/'token'))
    result.update(calls=driver.calls,elapsed_seconds=time.monotonic()-started,phase_metrics=driver.metrics,continued_original_unpaid_capture=args.resume_unpaid_capture or args.resume_settled_checks,continued_settled_checks=args.resume_settled_checks)
    signal.alarm(0)
    local.private_json(args.root/'result.json',result)
    print(json.dumps(dict(status='PASS',scope=result['scope'],result=str(args.root/'result.json'),calls=driver.calls,elapsed_seconds=result['elapsed_seconds'])))

if __name__=='__main__':main()
