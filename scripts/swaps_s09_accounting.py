#!/usr/bin/env python3
"""Finite S09 joins over authenticated replay/wallet results and read-only Core.

No services, signing, file access or lifecycle actions occur here. Inputs and the
returned detailed associations are private runtime evidence. PASS is scoped to
these joins; the caller owns original commands, verified readers and cleanup.
"""
from decimal import Decimal
import hashlib

CEC = '00' * 32
ACTORS = ('alice', 'bob', 'carol')
OWNER_HANDLES = ('p', 'q', 'r')  # Maintained native snapshot writer's owner ordinals.


def need(value, code):
    if not value:
        raise RuntimeError('S09_ACCOUNTING_' + code)


def amount(value):
    need(type(value) is int or (isinstance(value, str) and value.isascii()
         and value.isdecimal() and (value == '0' or not value.startswith('0'))), 'INTEGER')
    result = int(value)
    need(result >= 0, 'NONNEGATIVE')
    return result


def identity(value):
    need(isinstance(value, str) and len(value) == 64 and value != CEC
         and all(c in '0123456789abcdef' for c in value), 'IDENTITY')
    return value


def verify_native(replay, initial_snapshots, final_snapshots, journey, selections, *, include_onward=True):
    """Join the exact native effects, original notes, outputs and final cut.

    journey: checked_height, native_transactions [bootstrap, Fund, Claim, onward],
    original_payout (nullifier), native_escrow_commitment/consumption.
    selections: genesis_inputs (fixture's audited result), bootstrap (protected
    intake result), fund/claim (actual financial captures, transaction + inputs).
    Snapshots use the maintained owner snapshot schema, ordered Alice/Bob/Carol.
    """
    cut = amount(journey['checked_height'])
    need(replay['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and replay['height'] == cut
         and replay['signed_state_checkpoint']['signed_follow_on_height'] == cut + 1,
         'SIGNED_FINAL_CUT')
    expected = [identity(tx) for tx in journey['native_transactions']]
    effect_count, input_count, output_count = (4, 6, 7) if include_onward else (3, 5, 6)
    records, applied = replay['monetary_records'], replay['applied_transactions']
    need(len(expected) == len(set(expected)) == len(records) == len(applied) == effect_count
         and {r['transaction'] for r in records} == {r['transaction'] for r in applied}
         == set(expected) and replay['operation_count'] == effect_count, 'EXACT_EFFECTS')
    by_tx = {r['transaction']: r for r in records}
    ordered = [by_tx[tx] for tx in expected]
    need([(r['height'], r['index']) for r in ordered]
         == sorted((r['height'], r['index']) for r in ordered), 'EFFECT_ORDER')
    need(all((r['height'], r['index']) == next((a['height'], a['index'])
             for a in applied if a['transaction'] == r['transaction']) for r in records),
         'APPLIED_MONETARY_POSITIONS')
    need(all(amount(r['fee']) == 1 for r in records)
         and amount(replay['staking']['funded_fee_atoms']) == effect_count
         and amount(replay['collected_fees_atomic']) == amount(replay['outstanding_fee_holdings_atomic']) == 0,
         'EXACT_EXPLICIT_FEES')
    nullifiers = [identity(n) for r in records for n in r['nullifiers']]
    need(len(nullifiers) == len(set(nullifiers)) == input_count
         and set(replay['nullifiers_hex']) == set(nullifiers)
         and amount(replay['spent_count']) == input_count, 'EXACT_DISTINCT_CONSUMPTIONS')
    need(len(initial_snapshots) == len(final_snapshots) == 3, 'THREE_OWNER_SNAPSHOTS')
    for snapshots in (initial_snapshots, final_snapshots):
        need([s['owner'] for s in snapshots] == list(OWNER_HANDLES), 'OWNER_ORDER')
        need(len({(s['height'], s['state_hash'], s['tree_root'], s['tree_size'])
                  for s in snapshots}) == 1, 'SHARED_OWNER_CUT')
    need(all(s['height'] == cut and s['state_hash'] == replay['state_hash_hex']
             and s['tree_root'] == replay['root_hex'] and s['tree_size'] == replay['tree_size']
             and s['payment_count'] == effect_count and amount(s['fee_holding']) == 0
             for s in final_snapshots), 'FINAL_REPLAY_OWNER_JOIN')
    need(all(s['payment_count'] == 0 for s in initial_snapshots)
         and initial_snapshots[1]['notes'] == [], 'BOB_ZERO_BEFORE_ANY_PAYMENT')
    initial_balances = [amount(s['balances'].get(CEC, 0)) for s in initial_snapshots]
    final_balances = [amount(s['balances'].get(CEC, 0)) for s in final_snapshots]
    expected_balances = [1039, 1, 26] if include_onward else [1000, 41, 26]
    need(initial_balances == [1000, 0, 70] and final_balances == expected_balances
         and sum(initial_balances) == sum(final_balances) + effect_count == 1070, 'SELECTED_STOCK')
    genesis = selections['genesis_inputs']
    need(genesis['bob_no_allocation_or_staking_right'] is True
         and genesis['bob'] == [] and amount(genesis['selected_initial_atoms']) == 1070
         and amount(genesis['genesis_issued']) == amount(replay['native_supply']['genesis_issued']),
         'AUTHENTICATED_ZERO_BOB_GENESIS')
    for actor, wanted, snapshot in zip(ACTORS, ([1000], [], [30, 40]), initial_snapshots):
        native = [n for n in snapshot['notes'] if n['asset'] == CEC]
        need(sorted(amount(n['amount']) for n in native) == wanted
             and all(n['eligible'] is True and n['spent'] is False and n['locked'] is False for n in native)
             and {(n['commitment'], n['nullifier'], amount(n['amount'])) for n in native}
             == {(n['commitment'], n['nullifier'], amount(n['amount'])) for n in genesis[actor]},
             'INITIAL_NOTE_IDENTITY')
    notes = {}
    for actor, snapshot in zip(ACTORS, final_snapshots):
        for note in snapshot['notes']:
            cm = identity(note['commitment'])
            need(cm not in notes, 'UNIQUE_ORDINARY_NOTE')
            notes[cm] = (actor, note)
        native_eligible = [n for n in snapshot['notes'] if n['asset'] == CEC and n['eligible'] is True]
        need(sum(amount(n['amount']) for n in native_eligible) == amount(snapshot['balances'].get(CEC, 0))
             and all(n['spent'] is False and n['locked'] is False for n in native_eligible),
             'FINAL_BALANCE_FROM_ELIGIBLE_NOTES')
    bootstrap, fund, claim = ordered[:3]
    need([len(r['outputs']) for r in ordered] == [2, 2, 2, 1][:effect_count], 'EXACT_OUTPUT_SHAPES')
    output_commitments = [identity(cm) for r in ordered for cm in r['outputs']]
    need(len(output_commitments) == len(set(output_commitments)) == output_count
         and set(output_commitments) <= set(replay['commitments_hex']), 'OUTPUT_COMMITMENT_SET')
    escrow = identity(journey['native_escrow_commitment'])
    consumption = identity(journey['native_escrow_consumption'])
    need(fund['outputs'][0] == escrow and escrow not in notes, 'ESCROW_NOT_ORDINARY_BALANCE')

    def output(record, index, actor, atoms, spent):
        cm = record['outputs'][index]
        owner, n = notes[cm]
        need(owner == actor and n['origin'] == record['transaction'] and n['index'] == index
             and n['asset'] == CEC and amount(n['amount']) == atoms and n['spent'] is spent
             and type(n['locked']) is bool and (spent or n['locked'] is False)
             and n['eligible'] is (not spent), 'ORIGINAL_OUTPUT_INTAKE')
        return n

    received = output(bootstrap, 0, 'bob', 2, True)
    carol_change = output(bootstrap, 1, 'carol', 27, True)
    carol_final = output(fund, 1, 'carol', 26, False)
    payout = output(claim, 0, 'bob', 40, include_onward)
    bob_final = output(claim, 1, 'bob', 1, False)
    associations = dict(bootstrap_received=received, bootstrap_change=carol_change,
                        carol_final=carol_final, payout=payout, bob_final=bob_final)
    if include_onward:
        onward = ordered[3]
        need(onward['nullifiers'] == [payout['nullifier']], 'EXACT_ONWARD_INPUT')
        associations['alice_received'] = output(onward, 0, 'alice', 39, False)
    carol_initial = {amount(n['amount']): n for n in genesis['carol']}
    need(bootstrap['nullifiers'] == [carol_initial[30]['nullifier']]
         and set(fund['nullifiers']) == {carol_initial[40]['nullifier'], carol_change['nullifier']}
         and set(claim['nullifiers']) == {consumption, received['nullifier']}
         and payout['nullifier'] == journey['original_payout'], 'EXACT_ORIGINAL_INPUT_OUTPUT_CHAIN')
    boot = selections['bootstrap']
    need(boot['transaction'] == expected[0], 'BOOTSTRAP_SELECTION_TRANSACTION')
    for field, note in [('bob_received', received), ('carol_change', carol_change)]:
        observed = boot[field]
        need(observed['eligible'] is True and observed['transaction'] == note['origin']
             and observed['output_index'] == note['index']
             and all(observed[k] == note[k] for k in ('commitment', 'nullifier'))
             and amount(observed['amount']) == amount(note['amount']), 'PROTECTED_BOOTSTRAP_SELECTION')
    for name, record, wanted in [('fund', fund, set(fund['nullifiers'])),
                                  ('claim', claim, {received['nullifier']})]:
        capture = selections[name]
        need(capture['transaction'] == record['transaction'] and len(capture['inputs']) == len(wanted)
             and set(capture['inputs']) == wanted
             and capture['trade_id'] == identity(journey['trade_id_hex']), 'ACTUAL_FINANCIAL_INPUT_SELECTION')
    for before, after in zip(initial_snapshots, final_snapshots):
        assets = set(before['balances']) | set(after['balances'])
        need(all(amount(before['balances'].get(a, 0)) == amount(after['balances'].get(a, 0))
                 for a in assets if a != CEC), 'UNRELATED_ASSET_BALANCES')
        need(before['supplies']['tokens'] == after['supplies']['tokens']
             and after['supplies']['records_sha256'] == replay['registry_records_sha256_hex']
             and {k: str(v) for k, v in after['supplies']['native'].items()}
             == {k: str(v) for k, v in replay['native_supply'].items()}, 'REGISTRY_SUPPLY_JOIN')
    partition = replay['genesis_partition']
    need(amount(partition['issued']) == amount(genesis['genesis_issued'])
         and amount(partition['bonded']) == 4_000_000_000_000
         and amount(partition['locked']) == 45_000_000_000_000, 'UNCHANGED_GENESIS_PARTITIONS')
    return dict(status='PASS', scope='native signed replay and authenticated owner joins',
                checked_height=cut, signed_successor=cut + 1, trade_id_hex=journey['trade_id_hex'],
                native_backing=dict(native_funding_transaction_id_hex=expected[1],
                    native_escrow_commitment_hex=escrow, native_consumption_hex=consumption,
                    native_consumed_by_transaction_id_hex=expected[2]),
                signed_checkpoint=replay['signed_state_checkpoint'],
                monetary_records=records, applied_transactions=applied, explicit_cec_fees=effect_count,
                swap_cec_fees=2, bootstrap_cec_fees=1, onward_cec_fees=int(include_onward),
                initial_balances=dict(zip(ACTORS, initial_balances)), final_balances=dict(zip(ACTORS, final_balances)),
                output_associations=associations,
                native_supply=replay['native_supply'], genesis_partition=partition,
                issued_atomic=replay['issued_atomic'], funded_subsidy_atoms=replay['staking']['funded_subsidy_atoms'],
                registry_digest_hex=replay['registry_digest_hex'],
                registry_records_sha256_hex=replay['registry_records_sha256_hex'])


def sats(value):
    need(type(value) is not float and type(value) is not bool, 'BTC_FLOAT_FORBIDDEN')
    number = Decimal(value) * 100_000_000
    need(number.is_finite() and number == number.to_integral_value() and number >= 0, 'BTC_EXACT_SATOSHIS')
    return int(number)


def _raw_transaction(transaction):
    """Recompute txid/wtxid and join every decoded input/output/witness byte."""
    raw = bytes.fromhex(transaction['hex'])
    need(10 <= len(raw) <= 4_000_000, 'BTC_RAW_SIZE')
    position = 0

    def take(size):
        nonlocal position
        need(0 <= size <= len(raw) - position, 'BTC_RAW_TRUNCATED')
        result = raw[position:position + size]
        position += size
        return result

    def compact():
        first = take(1)[0]
        if first < 253:
            return first
        width, minimum = {253: (2, 253), 254: (4, 65536), 255: (8, 2**32)}[first]
        result = int.from_bytes(take(width), 'little')
        need(result >= minimum, 'BTC_COMPACT_CANONICAL')
        return result

    version = take(4)
    segwit = raw[position:position + 2] == b'\x00\x01'
    if segwit:
        take(2)
    start = position
    count = compact()
    need(0 < count <= 10000 and count == len(transaction['vin']), 'BTC_INPUT_COUNT')
    for decoded in transaction['vin']:
        txid, vout = take(32)[::-1].hex(), int.from_bytes(take(4), 'little')
        script, sequence = take(compact()).hex(), int.from_bytes(take(4), 'little')
        need(decoded['txid'] == txid and decoded['vout'] == vout
             and decoded['scriptSig']['hex'] == script and decoded['sequence'] == sequence, 'BTC_RAW_INPUT_JOIN')
    count = compact()
    need(0 < count <= 10000 and count == len(transaction['vout']), 'BTC_OUTPUT_COUNT')
    for index, decoded in enumerate(transaction['vout']):
        value, script = int.from_bytes(take(8), 'little'), take(compact()).hex()
        need(decoded['n'] == index and sats(decoded['value']) == value
             and decoded['scriptPubKey']['hex'] == script, 'BTC_RAW_OUTPUT_JOIN')
    base = raw[start:position]
    witnesses = []
    if segwit:
        for decoded in transaction['vin']:
            count = compact()
            need(count <= 10000, 'BTC_WITNESS_COUNT')
            stack = [take(compact()) for _ in range(count)]
            need([item.hex() for item in stack] == decoded.get('txinwitness', []), 'BTC_RAW_WITNESS_JOIN')
            witnesses.append(stack)
    locktime = take(4)
    need(position == len(raw) and int.from_bytes(version, 'little', signed=True) == transaction['version']
         and int.from_bytes(locktime, 'little') == transaction['locktime'], 'BTC_RAW_FRAME')
    double = lambda data: hashlib.sha256(hashlib.sha256(data).digest()).digest()[::-1].hex()
    need(double(version + base + locktime) == transaction['txid']
         and double(raw) == transaction['hash'], 'BTC_RAW_TXID_WTXID')
    stripped_size = len(version + base + locktime)
    weight = stripped_size * 3 + len(raw)
    need(transaction['size'] == len(raw) and transaction['weight'] == weight
         and transaction['vsize'] == (weight + 3) // 4, 'BTC_RAW_WEIGHT')
    return witnesses


def verify_bitcoin(core, setup, terminal_receipts, owner_observations, ceiling, *, desktop_funding=False):
    """Read-only original Fund/Claim accounting; Core lifetime belongs to caller.

    terminal_receipts are the existing [Fund(owner=1), Claim(owner=2)] combined
    query/verified-delivery results. The desktop case joins Bob's actual original
    submit identity directly to independent canonical Core observations and uses
    the distinct peer for the native backing. It never reopens a desktop actor.
    Core RPC monetary values must retain Decimal or decimal-string precision.
    """
    need(type(ceiling) is int and ceiling >= 1000 and setup['mocktime_used'] is False
         and setup['trade_transactions'] == 0, 'BTC_SELECTED_SETUP')
    rpc = core.rpc
    need(rpc('getblockhash', ['0']) == setup['genesis'], 'BTC_EXACT_GENESIS')
    before_hash = rpc('getbestblockhash')
    before = rpc('getblockheader', [before_hash, 'true'])
    need(before['hash'] == before_hash and before['confirmations'] > 0, 'BTC_CANONICAL_SOURCE_TIP')
    cache = {}

    def transaction_at(txid):
        if txid not in cache:
            row = rpc('getrawtransaction', [txid, 'true'])
            need(row['txid'] == txid and row['confirmations'] >= 2, 'BTC_CONFIRMED_ORIGINAL_PARENT')
            header = rpc('getblockheader', [row['blockhash'], 'true'])
            need(header['hash'] == row['blockhash'] and header['confirmations'] >= 2
                 and rpc('getblockhash', [str(header['height'])]) == row['blockhash'], 'BTC_PARENT_CANONICAL_ANCESTRY')
            cache[txid] = row
        return cache[txid]

    originals = {r['kind']: r for r in setup['setup_transactions']}
    need(len(setup['setup_transactions']) == 3 and set(originals)
         == {'bob_funding', 'bob_refund_fee', 'carol_claim_fee'}
         and set(setup['coins']) == set(originals), 'BTC_EXACT_SETUP_COINS')
    for kind, expected_atoms in [('bob_funding', 1010000), ('bob_refund_fee', 100000), ('carol_claim_fee', 100000)]:
        fixture = originals[kind]
        parent = transaction_at(fixture['transaction'])
        _raw_transaction(parent)
        output = parent['vout'][fixture['vout']]
        actor = 'carol' if kind == 'carol_claim_fee' else 'bob'
        need(setup['coins'][kind] == dict(parent=fixture['parent_hex'], vout=fixture['vout'])
             and parent['hex'] == fixture['parent_hex'] and output['n'] == fixture['vout']
             and sats(output['value']) == fixture['satoshis'] == expected_atoms
             and output['scriptPubKey']['hex'] == setup['actors'][actor]['script'], 'BTC_ORIGINAL_SETUP_PARENT')
    point = lambda row: row['transaction'] + ':' + str(row['vout'])
    need(setup['policy']['claim_fee_reserve'] == point(originals['carol_claim_fee'])
         and setup['policy']['refund_fee_reserve'] == point(originals['bob_refund_fee']), 'BTC_ORIGINAL_FEE_RESERVES')
    need([(r['action'], r['owner']) for r in terminal_receipts] == [('Fund', 1), ('Claim', 2)]
         and len({r['transaction_id_hex'] for r in terminal_receipts}) == 2, 'BTC_ORIGINAL_ACTOR_PAIR')
    transactions = {}
    for receipt in terminal_receipts:
        internal = identity(receipt['transaction_id_hex'])
        txid = bytes.fromhex(internal)[::-1].hex()
        tx = transaction_at(txid)
        witnesses = _raw_transaction(tx)
        independent_fund = desktop_funding and receipt['action'] == 'Fund'
        if independent_fund:
            owner_charge = receipt['owner_confirmation']
            block_height = amount(owner_charge['block_height'])
            need(identity(receipt['attempt_id_hex']) == owner_charge['attempt_id_hex']
                 and internal == owner_charge['transaction_id_hex']
                 and identity(owner_charge['terms_digest_hex']) == bytes(
                     owner_observations['carol']['abort_observation']['external']['terms']).hex()
                 and amount(owner_charge['unresolved_reserved_sats']) == 0
                 and rpc('getblockhash', [str(block_height)]) == tx['blockhash'] == owner_charge['block_hash'],
                 'BTC_DESKTOP_EXACT_ORIGINAL_CANONICAL_OWNER_JOIN')
            charge = delivery = None
        else:
            charge, delivery = receipt['canonical_charge'], receipt['checked_delivery']
            block = charge['block']
            need(block == delivery['block'] and rpc('getblockhash', [str(block['height'])]) == tx['blockhash'] == block['hash']
                 and charge['transaction'] == delivery['transaction'] == list(bytes.fromhex(internal))
                 and charge['wtxid'] == delivery['wtxid'] and bytes(charge['wtxid'])[::-1].hex() == tx['hash']
                 and charge['paid'] == delivery['paid'] and charge['principal_vout'] == 0
                 and delivery['principal_sats'] == 1000000 and delivery['outpoint'] == txid + ':0'
                 and delivery['path'] == ('Claim' if receipt['action'] == 'Claim' else None), 'BTC_CANONICAL_RECEIPT_JOIN')
        inputs = [coin['txid'] + ':' + str(coin['vout']) for coin in tx['vin']]
        need(len(inputs) == len(set(inputs)) and len(witnesses) == len(inputs)
             and all(stack for stack in witnesses), 'BTC_REAL_DISTINCT_WITNESS_INPUTS')
        input_atoms = sum(sats(transaction_at(coin['txid'])['vout'][coin['vout']]['value']) for coin in tx['vin'])
        fee = input_atoms - sum(sats(v['value']) for v in tx['vout'])
        recorded_fee = amount(owner_charge['paid_sats']) if independent_fund else amount(charge['paid'])
        need(recorded_fee == fee
             and fee == setup['fee_satoshis'][receipt['action']] == 1000
             and fee <= ceiling and fee >= tx['vsize'] * setup['policy']['minimum_sat_vbyte'], 'BTC_ACTUAL_VSIZE_FEES')
        need(len(tx['vout']) == 2 and sats(tx['vout'][0]['value']) == 1000000, 'BTC_FULL_PRINCIPAL')
        if receipt['action'] == 'Fund':
            need(inputs == [point(originals['bob_funding'])]
                 and sats(tx['vout'][1]['value']) == 9000
                 and tx['vout'][1]['scriptPubKey']['hex'] == setup['actors']['bob']['script'], 'BTC_FUND_AND_9000_CHANGE')
        else:
            fund = transactions['Fund']
            fund_display = bytes.fromhex(fund['transaction_id'])[::-1].hex()
            need(set(inputs) == {fund_display + ':0', setup['policy']['claim_fee_reserve']}
                 and sats(tx['vout'][1]['value']) == 99000
                 and all(v['scriptPubKey']['hex'] == setup['actors']['carol']['script'] for v in tx['vout']), 'BTC_CLAIM_AND_99000_CHANGE')
            htlc_index = inputs.index(fund_display + ':0')
            stack = witnesses[htlc_index]
            fund_script = transaction_at(fund_display)['vout'][0]['scriptPubKey']['hex']
            need(len(stack) == 4 and len(stack[1]) == 32 and stack[2] == b'\x01'
                 and fund_script == '0020' + hashlib.sha256(stack[-1]).hexdigest(), 'BTC_PUBLIC_CLAIM_WITNESS')
        transactions[receipt['action']] = dict(transaction_id=internal, wtxid=tx['hash'],
            principal_vout=0, principal_satoshis=1000000, actual_fee_satoshis=fee,
            inputs=inputs, change_satoshis=sats(tx['vout'][1]['value']),
            blockhash=tx['blockhash'], confirmations=tx['confirmations'], vsize=tx['vsize'],
            original_attempt_id=receipt['attempt_id_hex'], canonical_charge=charge, checked_delivery=delivery,
            owner_confirmation=owner_charge if independent_fund else None,
            proof_source='native receipt and independent canonical Bitcoin Core')
    reserve_point = originals['bob_refund_fee']
    remaining = [(bytes.fromhex(transactions['Claim']['transaction_id'])[::-1].hex(), 0, 1000000, 'carol'),
                 (bytes.fromhex(transactions['Claim']['transaction_id'])[::-1].hex(), 1, 99000, 'carol'),
                 (bytes.fromhex(transactions['Fund']['transaction_id'])[::-1].hex(), 1, 9000, 'bob'),
                 (reserve_point['transaction'], reserve_point['vout'], 100000, 'bob')]
    for txid, index, atoms, actor in remaining:
        coin = rpc('gettxout', [txid, str(index), 'true'])
        need(coin is not None and coin['confirmations'] >= 2 and sats(coin['value']) == atoms
             and coin['scriptPubKey']['hex'] == setup['actors'][actor]['script'], 'BTC_UNSPENT_FINAL_STOCK')
    need(sum(row['satoshis'] for row in originals.values())
         == sum(r[2] for r in remaining) + sum(r['actual_fee_satoshis'] for r in transactions.values())
         == 1210000, 'BTC_1210000_STOCK')
    setup_rows = []
    for fixture in originals.values():
        tx = transaction_at(fixture['transaction'])
        paid = sum(sats(transaction_at(c['txid'])['vout'][c['vout']]['value']) for c in tx['vin']) - sum(sats(o['value']) for o in tx['vout'])
        need(paid > 0, 'BTC_SETUP_FEES_SEPARATE')
        setup_rows.append(dict(kind=fixture['kind'], transaction=fixture['transaction'], vout=fixture['vout'],
                               fixture_satoshis=fixture['satoshis'], actual_fee_satoshis=paid))
    actors = ('carol',) if desktop_funding else ('bob', 'carol')
    need(set(owner_observations) == set(actors), 'BTC_SELECTED_ACTOR_OBSERVATIONS')
    native_backing = None
    trade_id = None
    for actor in actors:
        owner = owner_observations[actor]
        need(sum(amount(r['canonical_paid']) for r in owner['accounting']) == 1000
             and all(amount(r['unresolved_reserved']) == 0 for r in owner['accounting']), 'BTC_OWNER_CHARGED_ONCE')
        observed = owner['abort_observation']
        need(observed['decision'] == 'native_resolved' and observed['financial_effects'] is False
             and observed['external']['state'] == 'Claimed', 'BTC_OWNER_TERMINAL_RESOLUTION')
        current = {field: identity(observed[field]) for field in
                   ('native_funding_transaction_id_hex', 'native_escrow_commitment_hex',
                    'native_consumption_hex', 'native_consumed_by_transaction_id_hex')}
        need(native_backing is None or native_backing == current, 'BTC_BOTH_OWNERS_NATIVE_BACKING')
        current_trade = identity(owner['trade_id_hex'])
        need(trade_id is None or trade_id == current_trade, 'BTC_BOTH_OWNERS_TRADE')
        native_backing, trade_id = current, current_trade
    if not desktop_funding:
        need(owner_observations['bob']['abort_observation']['external']['terms']
             == owner_observations['carol']['abort_observation']['external']['terms'], 'BTC_BOTH_OWNERS_PRIVATE_TERMS')
    after_hash = rpc('getbestblockhash')
    after = rpc('getblockheader', [after_hash, 'true'])
    need(after['hash'] == after_hash and after['confirmations'] > 0
         and rpc('getblockhash', [str(before['height'])]) == before_hash, 'BTC_SOURCE_TIP_ANCESTRY')
    for tx in cache.values():
        header = rpc('getblockheader', [tx['blockhash'], 'true'])
        need(header['confirmations'] >= 2 and rpc('getblockhash', [str(header['height'])]) == tx['blockhash'], 'BTC_NO_ACCOUNTING_REORG')
    return dict(status='PASS', scope='original Bitcoin Fund/Claim raw witness and stock accounting',
                transactions=transactions, native_backing=native_backing, trade_id_hex=trade_id,
                initial_stock_satoshis=1210000, final_stock_satoshis=1208000,
                trade_fees_satoshis=2000, refund_reserve_satoshis=100000,
                setup_transactions=setup_rows, setup_fees_satoshis=sum(r['actual_fee_satoshis'] for r in setup_rows),
                source_tip_before=before_hash, source_tip_after=after_hash, mocktime_used=False)


def _self_test():
    """Synthetic dictionary/parser regressions; no cryptographic or live claim."""
    import copy
    import unittest

    def h(n):
        return f'{n:064x}'

    def note(n, tx, index, atoms, spent=False):
        return dict(origin=tx, index=index, commitment=h(100 + n), nullifier=h(n),
                    asset=CEC, amount=str(atoms), spent=spent, locked=False, eligible=not spent)

    def native_fixture():
        transactions = [h(n) for n in range(51, 55)]
        trade = h(70)
        alice, thirty, forty = note(1, CEC, 0, 1000), note(2, CEC, 1, 30), note(3, CEC, 2, 40)
        received, change = note(4, transactions[0], 0, 2, True), note(5, transactions[0], 1, 27, True)
        carol_final = note(6, transactions[1], 1, 26)
        payout, bob_final = note(7, transactions[2], 0, 40, True), note(8, transactions[2], 1, 1)
        onward = note(9, transactions[3], 0, 39)
        supplies = dict(tokens=[], records_sha256=h(80), native=dict(genesis_issued='195000000000000',
                        future_issued='0', burned='0', eligible_rewards='0', precision=0))
        def snapshot(actor, notes, value, final):
            return dict(owner=OWNER_HANDLES[ACTORS.index(actor)], height=10 if final else 1, state_hash=h(81), tree_root=h(82),
                        tree_size=10 if final else 3, payment_count=4 if final else 0,
                        balances={CEC: str(value)}, notes=copy.deepcopy(notes), supplies=copy.deepcopy(supplies), fee_holding='0')
        initial = [snapshot('alice', [alice], 1000, False), snapshot('bob', [], 0, False),
                   snapshot('carol', [thirty, forty], 70, False)]
        spent = lambda n: dict(n, spent=True, eligible=False)
        final = [snapshot('alice', [alice, onward], 1039, True),
                 snapshot('bob', [received, payout, bob_final], 1, True),
                 snapshot('carol', [spent(thirty), spent(forty), change, carol_final], 26, True)]
        inputs = [[h(2)], [h(3), h(5)], [h(901), h(4)], [h(7)]]
        outputs = [[h(104), h(105)], [h(900), h(106)], [h(107), h(108)], [h(109)]]
        records = [dict(transaction=tx, height=i + 2, index=0, fee=1, nullifiers=inputs[i], outputs=outputs[i])
                   for i, tx in enumerate(transactions)]
        replay = dict(status='VERIFIED_SIGNED_FULL_REPLAY', height=10, signed_state_checkpoint={'signed_follow_on_height': 11},
            state_hash_hex=h(81), root_hex=h(82), tree_size=10, monetary_records=records,
            applied_transactions=[{k: r[k] for k in ('transaction', 'height', 'index')} for r in records],
            operation_count=4, staking=dict(funded_fee_atoms='4', funded_subsidy_atoms='0'),
            collected_fees_atomic='0', outstanding_fee_holdings_atomic='0', spent_count=6,
            nullifiers_hex=sum(inputs, []), commitments_hex=[h(101), h(102), h(103)] + sum(outputs, []),
            native_supply=supplies['native'], registry_records_sha256_hex=h(80), registry_digest_hex=h(83),
            genesis_partition=dict(issued='195000000000000', bonded='4000000000000', locked='45000000000000'),
            issued_atomic='195000000000000')
        journey = dict(checked_height=10, native_transactions=transactions, original_payout=h(7),
                       native_escrow_commitment=h(900), native_escrow_consumption=h(901), trade_id_hex=trade)
        def intake(n):
            return dict(amount=int(n['amount']), nullifier=n['nullifier'], commitment=n['commitment'],
                        transaction=n['origin'], output_index=n['index'], eligible=True)
        selections = dict(genesis_inputs=dict(alice=[alice], bob=[], carol=[thirty, forty],
                              bob_no_allocation_or_staking_right=True, selected_initial_atoms=1070,
                              genesis_issued='195000000000000'),
                          bootstrap=dict(transaction=transactions[0], bob_received=intake(received), carol_change=intake(change)),
                          fund=dict(transaction=transactions[1], trade_id=trade, inputs=inputs[1]),
                          claim=dict(transaction=transactions[2], trade_id=trade, inputs=[h(4)]))
        return replay, initial, final, journey, selections

    class AccountingTests(unittest.TestCase):
        def test_desktop_three_effect_stock_retains_exact_eligible_payout(self):
            replay, initial, final, journey, selections = native_fixture()
            replay['monetary_records'].pop()
            replay['applied_transactions'].pop()
            replay['nullifiers_hex'].remove(h(7))
            replay['commitments_hex'].remove(h(109))
            replay['operation_count'] = replay['staking']['funded_fee_atoms'] = 3
            replay['spent_count'] = 5
            journey['native_transactions'].pop()
            final[0]['notes'].pop()
            final[0]['balances'][CEC] = '1000'
            final[1]['balances'][CEC] = '41'
            final[1]['notes'][1].update(spent=False, eligible=True)
            for snapshot in final:
                snapshot['payment_count'] = 3
            report = verify_native(replay, initial, final, journey, selections, include_onward=False)
            self.assertEqual(report['explicit_cec_fees'], 3)
            self.assertTrue(report['output_associations']['payout']['eligible'])
            final[1]['notes'][1]['locked'] = True
            with self.assertRaises(RuntimeError):
                verify_native(replay, initial, final, journey, selections, include_onward=False)

        def test_four_effect_stock_and_original_intake(self):
            result = verify_native(*native_fixture())
            self.assertEqual(result['final_balances'], dict(alice=1039, bob=1, carol=26))
            self.assertEqual(result['explicit_cec_fees'], 4)

        def test_native_writer_owner_handles_are_exact_and_ordered(self):
            for wrong in (['alice','bob','carol'],['q','p','r']):
                args=copy.deepcopy(native_fixture())
                for row,owner in zip(args[2],wrong):row['owner']=owner
                with self.subTest(owners=wrong),self.assertRaisesRegex(RuntimeError,'OWNER_ORDER'):
                    verify_native(*args)

        def test_crossed_input_intake_fee_and_zero_bob_refuse(self):
            for change in range(6):
                args = copy.deepcopy(native_fixture())
                replay, initial, final, journey, selections = args
                if change == 0:
                    replay['monetary_records'][3]['nullifiers'] = [h(8)]
                elif change == 1:
                    final[1]['notes'][1]['commitment'] = h(777)
                elif change == 2:
                    replay['staking']['funded_fee_atoms'] = '3'
                elif change == 3:
                    initial[1]['notes'] = [note(20, CEC, 0, 0)]
                elif change == 4:
                    selections['bootstrap']['bob_received']['eligible'] = False
                else:
                    final[0]['balances'][h(44)] = '1'
                with self.subTest(change=change), self.assertRaises((RuntimeError, KeyError)):
                    verify_native(*args)

        def test_raw_witness_txid_and_amount_binding(self):
            base = b'\x01' + bytes.fromhex(h(25))[::-1] + bytes(4) + b'\x00' + bytes.fromhex('ffffffff')
            base += b'\x01' + (1).to_bytes(8, 'little') + b'\x01\x51'
            raw = b'\x02\x00\x00\x00\x00\x01' + base + b'\x01\x01\x30' + bytes(4)
            stripped = raw[:4] + base + bytes(4)
            double = lambda data: hashlib.sha256(hashlib.sha256(data).digest()).digest()[::-1].hex()
            weight = len(stripped) * 3 + len(raw)
            tx = dict(hex=raw.hex(), version=2, locktime=0, txid=double(stripped), hash=double(raw),
                      size=len(raw), weight=weight, vsize=(weight + 3) // 4,
                      vin=[dict(txid=h(25), vout=0, scriptSig={'hex': ''}, sequence=2**32 - 1, txinwitness=['30'])],
                      vout=[dict(n=0, value=Decimal('0.00000001'), scriptPubKey={'hex': '51'})])
            self.assertEqual(_raw_transaction(tx), [[b'\x30']])
            for field in ('witness', 'amount', 'wtxid'):
                wrong = copy.deepcopy(tx)
                if field == 'witness':
                    wrong['vin'][0]['txinwitness'] = ['31']
                elif field == 'amount':
                    wrong['vout'][0]['value'] = Decimal('0.00000002')
                else:
                    wrong['hash'] = h(1)
                with self.subTest(field=field), self.assertRaises(RuntimeError):
                    _raw_transaction(wrong)
            with self.assertRaises(RuntimeError):
                sats(0.01)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(AccountingTests))
    need(result.wasSuccessful(), 'SYNTHETIC_TEST_FAILURE')


if __name__ == '__main__':
    import sys
    need(sys.argv[1:] == ['--self-test'], 'SELF_TEST_ENTRY_ONLY')
    _self_test()
