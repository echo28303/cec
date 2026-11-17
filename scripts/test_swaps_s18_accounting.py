#!/usr/bin/env python3
"""Pure schema, stock, original-input and Core-adapter checks; no services."""
import copy
from decimal import Decimal
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

import swaps_s18_accounting as accounting


def h(number):
    return f'{number:064x}'


def note(number, tx, index, atoms, owner=None, spent=False):
    value = dict(origin=tx, index=index, commitment=h(100 + number), nullifier=h(number),
                 asset=accounting.CEC, amount=atoms, spent=spent, locked=False, eligible=not spent)
    if owner is not None:
        value['owner'] = owner
    return value


def native_fixture():
    cec = accounting.CEC
    txs = [h(i) for i in range(51, 56)]
    fund_id, adopt_id, exit_id, claim_id, onward_id = txs
    alice, bob_fee, carol_principal, carol_fee = [note(i, cec, i, atoms) for i, atoms in enumerate((1000, 30, 40, 30), 1)]
    fee_stock = dict(note(5, cec, 10, 1000, 'validator3'), ordinal=10)
    dpos_change = note(6, exit_id, 0, 999, 'validator3')
    carol_change = note(7, fund_id, 1, 29)
    payout, bob_change = note(8, claim_id, 0, 40, spent=True), note(9, claim_id, 1, 29)
    onward = note(10, onward_id, 0, 39)
    native_supply = dict(genesis_issued=str(accounting.GENESIS_ATOMS), future_issued='0', burned='0',
                         eligible_rewards=0, precision=0)
    supplies = dict(native=native_supply, tokens=[], records_sha256=h(80))

    def snapshot(index, notes, balance, final):
        return dict(owner=accounting.OWNER_HANDLES[index], height=6 if final else 1,
                    state_hash=h(81), tree_root=h(82), tree_size=20 if final else 10,
                    payment_count=5 if final else 0, fee_holding='0', balances={cec: balance},
                    notes=copy.deepcopy(notes), supplies=copy.deepcopy(supplies))

    initial = [snapshot(0, [alice], 1000, False), snapshot(1, [bob_fee], 30, False),
               snapshot(2, [carol_principal, carol_fee], 70, False)]
    spent = lambda n: dict(n, spent=True, eligible=False)
    final = [snapshot(0, [alice, onward], 1039, True), snapshot(1, [spent(bob_fee), payout, bob_change], 29, True),
             snapshot(2, [spent(carol_principal), spent(carol_fee), carol_change], 29, True)]
    nfs = [[carol_principal['nullifier'], carol_fee['nullifier']], [], [fee_stock['nullifier'], h(902)],
           [h(901), bob_fee['nullifier']], [payout['nullifier']]]
    outputs = [[h(900), carol_change['commitment']], [], [dpos_change['commitment']],
               [payout['commitment'], bob_change['commitment']], [onward['commitment']]]
    fees = [1, 0, 1, 1, 1]
    records = [dict(transaction=tx, height=i + 2, index=0, fee=fees[i], nullifiers=nfs[i], outputs=outputs[i])
               for i, tx in enumerate(txs)]
    owners = {name: h(200 + i) for i, name in enumerate(accounting.VALIDATORS)}
    pools = [dict(financial_owner_hex=owners[name], backing_quanta=bond * accounting.Q + (4 * accounting.Q if i == 0 else 0),
                  held_reserve_quanta=0, commission_reserve_quanta=0, paid_native_quanta='0',
                  funded_rewards_quanta=4 * accounting.Q if i == 0 else 0)
             for i, (name, bond) in enumerate(zip(accounting.VALIDATORS, accounting.BONDS))]
    funding = [dict(height=height, fee_atoms=fees[height - 2] if height >= 2 else 0, reward_atoms=0,
                    allocations=[dict(allocation_atoms=fees[height - 2] if height >= 2 else 0)])
               for height in range(1, 7)]
    replay = dict(status='VERIFIED_SIGNED_FULL_REPLAY', height=6, signed_state_checkpoint={'signed_follow_on_height': 7},
                  monetary_records=records, applied_transactions=[{k: r[k] for k in ('transaction', 'height', 'index')} for r in records],
                  operation_count=5, spent_count=sum(map(len, nfs)), nullifiers_hex=sum(nfs, []),
                  commitments_hex=[n['commitment'] for n in [alice, bob_fee, carol_principal, carol_fee, fee_stock]] + sum(outputs, []),
                  state_hash_hex=h(81), root_hex=h(82), tree_size=20, collected_fees_atomic='0', outstanding_fee_holdings_atomic='0',
                  staking=dict(evidence_complete=True, funded_fee_atoms='4', funded_subsidy_atoms='0', pools=pools, funding_records=funding),
                  native_supply=native_supply, issued_atomic=str(accounting.GENESIS_ATOMS), registry_records_sha256_hex=h(80),
                  genesis_partition=dict(issued=str(accounting.GENESIS_ATOMS), bonded=str(sum(accounting.BONDS)),
                                         locked='45000000000000', liquid='151000000000000'))
    journey = dict(checked_height=6, native_transactions=[fund_id, claim_id, onward_id], original_payout=payout['nullifier'],
                   native_escrow_commitment=h(900), native_escrow_consumption=h(901), trade_id_hex=h(70))
    selections = dict(genesis_inputs=dict(alice=[alice], bob=[bob_fee], carol=[carol_principal, carol_fee],
                                         selected_initial_atoms=1100, genesis_issued=str(accounting.GENESIS_ATOMS)),
                      fund=dict(transaction=fund_id, inputs=nfs[0], trade_id=h(70)),
                      claim=dict(transaction=claim_id, inputs=[bob_fee['nullifier']], trade_id=h(70)),
                      validator_financial_owners=owners,
                      dpos_effects=[dict(transaction=adopt_id, action='Adopt', owner='validator3', fee=0,
                                         claim_nullifiers=[], native_inputs=[], native_outputs=[]),
                                    dict(transaction=exit_id, action='RequestExit', owner='validator3', fee=1, exit_atoms=1,
                                         claim_nullifiers=[h(902)], native_inputs=[fee_stock], native_outputs=[dpos_change])],
                      dpos_fee_stock=dict(initial_note=fee_stock, final_notes=[dpos_change]))
    return replay, initial, final, journey, selections


def btc_transaction(inputs, outputs, witnesses):
    double = lambda data: hashlib.sha256(hashlib.sha256(data).digest()).digest()[::-1].hex()
    base = bytes([len(inputs)])
    for txid, index in inputs:
        base += bytes.fromhex(txid)[::-1] + index.to_bytes(4, 'little') + b'\x00' + bytes.fromhex('ffffffff')
    base += bytes([len(outputs)])
    for atoms, script in outputs:
        raw_script = bytes.fromhex(script)
        base += atoms.to_bytes(8, 'little') + bytes([len(raw_script)]) + raw_script
    witness = b''
    for stack in witnesses:
        witness += bytes([len(stack)])
        for item in stack:
            witness += bytes([len(item)]) + item
    version, lock = b'\x02\x00\x00\x00', bytes(4)
    raw = version + b'\x00\x01' + base + witness + lock
    weight = len(version + base + lock) * 3 + len(raw)
    return dict(hex=raw.hex(), txid=double(version + base + lock), hash=double(raw), version=2, locktime=0,
                size=len(raw), weight=weight, vsize=(weight + 3) // 4, blockhash=h(999), confirmations=3,
                vin=[dict(txid=txid, vout=index, sequence=2**32 - 1, scriptSig={'hex': ''},
                          txinwitness=[i.hex() for i in stack]) for (txid, index), stack in zip(inputs, witnesses)],
                vout=[dict(n=i, value=Decimal(atoms) / 100_000_000, scriptPubKey={'hex': script})
                      for i, (atoms, script) in enumerate(outputs)])


def bitcoin_fixture():
    bob, carol = '51', '52'
    mining = btc_transaction([(h(950), 0)], [(10_000_000, bob)] * 3, [[b'\x30']])
    transactions = {mining['txid']: mining}
    rows = []
    coins = {}
    for index, (kind, atoms, script) in enumerate((('bob_funding', 1_010_000, bob),
                                                 ('bob_refund_fee', 100_000, bob), ('carol_claim_fee', 100_000, carol))):
        tx = btc_transaction([(mining['txid'], index)], [(atoms, script), (10_000_000 - atoms - 1000, bob)], [[b'\x30']])
        transactions[tx['txid']] = tx
        rows.append(dict(kind=kind, transaction=tx['txid'], vout=0, satoshis=atoms, parent_hex=tx['hex']))
        coins[kind] = dict(parent=tx['hex'], vout=0)
    point = lambda row: row['transaction'] + ':0'
    redeem = b'\x51'
    htlc = '0020' + hashlib.sha256(redeem).hexdigest()
    fund = btc_transaction([(rows[0]['transaction'], 0)], [(1_000_000, htlc), (9000, bob)], [[b'\x30']])
    claim = btc_transaction([(fund['txid'], 0), (rows[2]['transaction'], 0)], [(1_000_000, carol), (99000, carol)],
                            [[b'\x30', b'p' * 32, b'\x01', redeem], [b'\x30']])
    transactions.update({fund['txid']: fund, claim['txid']: claim})
    setup = dict(genesis=h(990), mocktime_used=False, trade_transactions=0,
                 setup_transactions=rows, coins=coins, actors={'bob': {'script': bob}, 'carol': {'script': carol}},
                 policy=dict(claim_fee_reserve=point(rows[2]), refund_fee_reserve=point(rows[1]), minimum_sat_vbyte=2),
                 fee_satoshis=dict(Fund=1000, Claim=1000))
    receipts = []
    for action, owner, tx in [('Fund', 1, fund), ('Claim', 2, claim)]:
        internal = bytes.fromhex(tx['txid'])[::-1]
        charge = dict(block={'hash': h(999), 'height': 1}, transaction=list(internal),
                      wtxid=list(bytes.fromhex(tx['hash'])[::-1]), paid=1000, principal_vout=0)
        delivery = dict(charge, principal_sats=1_000_000, outpoint=tx['txid'] + ':0', path='Claim' if action == 'Claim' else None)
        receipts.append(dict(action=action, owner=owner, transaction_id_hex=internal.hex(),
                             canonical_charge=charge, checked_delivery=delivery))
    backing = dict(native_funding_transaction_id_hex=h(51), native_escrow_commitment_hex=h(900),
                   native_consumption_hex=h(901), native_consumed_by_transaction_id_hex=h(54))
    observations = {actor: dict(trade_id_hex=h(70), accounting=[dict(canonical_paid=1000, unresolved_reserved=0)],
                                abort_observation=dict(backing, decision='native_resolved', financial_effects=False,
                                                       external=dict(state='Claimed', terms={'original': True})))
                    for actor in ('bob', 'carol')}

    class Core:
        spent_reserve = False

        def rpc(self, method, args=None):
            args = args or []
            if method == 'getblockhash':
                return setup['genesis'] if args[0] == '0' else h(999)
            if method == 'getbestblockhash':
                return h(999)
            if method == 'getblockheader':
                return dict(hash=h(999), confirmations=3, height=1)
            if method == 'getrawtransaction':
                return transactions[args[0]]
            if method == 'gettxout':
                if self.spent_reserve and args[0] == rows[1]['transaction']:
                    return None
                output = transactions[args[0]]['vout'][int(args[1])]
                return dict(output, confirmations=3)
            raise AssertionError(method)

    mapping = [dict(actor=actor, owner=owner, index=index)
               for index, (actor, owner) in enumerate(zip(accounting.ACTORS, accounting.OWNER_HANDLES))]
    return Core(), setup, receipts, observations, 10000, mapping


class AccountingTests(unittest.TestCase):
    def test_three_swap_effects_and_separate_dpos_fee(self):
        result = accounting.verify_native(*native_fixture())
        self.assertEqual(result['final_balances'], dict(alice=1039, bob=29, carol=29))
        self.assertEqual((result['swap_fees'], result['dpos_fees']), (3, 1))

    def test_permuted_or_wrong_owner_names_refuse(self):
        for wrong in (['alice', 'bob', 'carol'], ['q', 'p', 'r']):
            args = native_fixture()
            for snapshot, owner in zip(args[2], wrong):
                snapshot['owner'] = owner
            with self.subTest(owners=wrong), self.assertRaisesRegex(RuntimeError, 'OWNER_ORDER'):
                accounting.verify_native(*args)

    def test_missing_or_crossed_accounting_joins_refuse(self):
        for change in range(6):
            args = native_fixture()
            replay, _, final, journey, selections = args
            if change == 0:
                del selections['dpos_fee_stock']
            elif change == 1:
                replay['staking']['funded_fee_atoms'] = 3
            elif change == 2:
                replay['monetary_records'][-1]['nullifiers'] = [final[1]['notes'][-1]['nullifier']]
            elif change == 3:
                selections['dpos_effects'][-1]['native_inputs'] = [selections['genesis_inputs']['bob'][0]]
            elif change == 4:
                replay['staking']['pools'][0]['financial_owner_hex'] = h(777)
            else:
                journey['native_transactions'][0], journey['native_transactions'][1] = journey['native_transactions'][1], journey['native_transactions'][0]
            with self.subTest(change=change), self.assertRaises((RuntimeError, KeyError)):
                accounting.verify_native(*args)

    def test_bitcoin_whole_delivery_retains_independent_refund_reserve(self):
        result = accounting.verify_bitcoin(*bitcoin_fixture())
        self.assertEqual(result['final_stock_satoshis'], 1_208_000)
        self.assertEqual(result['refund_reserve_satoshis'], 100_000)
        self.assertEqual(result['setup_fees_satoshis'], 3000)

    def test_bitcoin_spent_refund_reserve_and_permuted_actors_refuse(self):
        args = bitcoin_fixture()
        args[0].spent_reserve = True
        with self.assertRaisesRegex(RuntimeError, 'UNSPENT_FINAL_STOCK'):
            accounting.verify_bitcoin(*args)
        args = bitcoin_fixture()
        args[-1][1]['actor'], args[-1][2]['actor'] = 'carol', 'bob'
        with self.assertRaisesRegex(RuntimeError, 'ACTUAL_OWNER_MAPPING'):
            accounting.verify_bitcoin(*args)

    def test_wrapper_scope_before_service_creation(self):
        spec = importlib.util.spec_from_file_location('s18_core_test', Path(__file__).with_name('cec-swap-btc-s18-local.py'))
        wrapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wrapper)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            core = object.__new__(wrapper.LocalCore)
            core.root = root
            (root / 'runtime.json').write_text(json.dumps(dict(schema='cec-swaps-s18-runtime-v1', native_directory=str(root / 'native'))))
            self.assertFalse(core.preflight_scope())
            (root / 'identities.json').write_text(json.dumps(dict(schema='cec-swaps-s18-identities-v1',
                owners={name: h(i + 1) for i, name in enumerate(('alice', 'bob', 'carol', 'reserve', *accounting.VALIDATORS))})))
            self.assertTrue(core.preflight_scope())
            (root / 'trade.json').write_text('{}')
            self.assertFalse(core.preflight_scope())


if __name__ == '__main__':
    unittest.main()
