#!/usr/bin/env python3
"""Finite S18 joins over one checked native replay and actual private captures.

This module performs no file access, signing or service lifecycle actions. The
caller owns normal replay authentication, captured native APIs and Core lifetime.
The Bitcoin route reuses the existing exact raw-transaction/witness accountant.
"""
from __future__ import annotations

import swaps_s09_accounting as bitcoin

CEC = '00' * 32
ACTORS = ('alice', 'bob', 'carol')
OWNER_HANDLES = ('p', 'q', 'r')
VALIDATORS = tuple(f'validator{i}' for i in range(4))
GENESIS_ATOMS = 200_000_000_000_000
BONDS = (1_600_000_000_000, 1_200_000_000_000, 800_000_000_000, 400_000_000_000)
Q = 4096


def need(value, code):
    if not value:
        raise RuntimeError('S18_ACCOUNTING_' + code)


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


def _native_note(note):
    need(note['asset'] == CEC, 'NATIVE_NOTE_ASSET')
    return identity(note['commitment']), identity(note['nullifier']), amount(note['amount'])


def _staking(replay, selections, records):
    staking = replay['staking']
    need(staking['evidence_complete'] is True, 'COMPLETE_STAKING_EVIDENCE')
    fee = sum(amount(r['fee']) for r in records)
    funded = amount(staking['funded_fee_atoms'])
    collector = amount(replay['collected_fees_atomic'])
    need(fee == funded + collector
         and amount(replay['outstanding_fee_holdings_atomic']) == collector, 'ACTUAL_FEE_CONSUMER')
    funding = staking['funding_records']
    need([r['height'] for r in funding] == list(range(1, amount(replay['height']) + 1)), 'COMPLETE_FUNDING_HISTORY')
    for row in funding:
        need(amount(row['fee_atoms']) == sum(amount(r['fee']) for r in records if r['height'] == row['height'])
             and sum(amount(a['allocation_atoms']) for a in row['allocations'])
             == amount(row['fee_atoms']) + amount(row['reward_atoms']), 'BLOCK_S_PLUS_F_ALLOCATION')
    subsidy = amount(staking['funded_subsidy_atoms'])
    need(sum(amount(r['fee_atoms']) for r in funding) == funded
         and sum(amount(r['reward_atoms']) for r in funding) == subsidy, 'CUMULATIVE_S_PLUS_F')
    owners = selections['validator_financial_owners']
    need(set(owners) == set(VALIDATORS), 'FOUR_NAMED_VALIDATOR_CUSTODIANS')
    keys = [identity(owners[name]) for name in VALIDATORS]
    need(len(set(keys)) == 4, 'DISTINCT_VALIDATOR_CUSTODIANS')
    pools = staking['pools']
    need(len(pools) == 4 and {p['financial_owner_hex'] for p in pools} == set(keys), 'POOL_CUSTODY_JOIN')
    for name, bond in zip(VALIDATORS, BONDS):
        pool = next(p for p in pools if p['financial_owner_hex'] == owners[name])
        held = sum(amount(pool[k]) for k in ('backing_quanta', 'held_reserve_quanta',
                                            'commission_reserve_quanta', 'paid_native_quanta'))
        need(held == bond * Q + amount(pool['funded_rewards_quanta']), 'POOL_PRINCIPAL_AND_REWARDS')
    need(sum(amount(p['funded_rewards_quanta']) for p in pools) == (subsidy + funded) * Q,
         'WHOLE_STAKING_S_PLUS_F')
    supply = replay['native_supply']
    need(amount(supply['genesis_issued']) == GENESIS_ATOMS and amount(supply['future_issued']) == subsidy
         and amount(supply['burned']) == 0 and amount(supply['precision']) == 0
         and amount(replay['issued_atomic']) == GENESIS_ATOMS + subsidy, 'ACTUAL_NATIVE_ISSUANCE')
    partition = replay['genesis_partition']
    need(amount(partition['issued']) == GENESIS_ATOMS and amount(partition['bonded']) == sum(BONDS)
         and amount(partition['locked']) == 45_000_000_000_000
         and amount(partition['liquid']) == 151_000_000_000_000, 'UNCHANGED_GENESIS_PARTITIONS')
    return dict(all_fees=fee, staking_fees=funded, outstanding_collector=collector, subsidy=subsidy)


def _dpos_stock(replay, selections, by_tx):
    """Captured ordinary fee notes and claim nullifiers occupy separate domains."""
    stock = selections['dpos_fee_stock']
    initial = stock['initial_note']
    cm, nf, atoms = _native_note(initial)
    need(initial['owner'] == 'validator3' and amount(initial['ordinal']) == 10 and atoms == 1000
         and cm in replay['commitments_hex'], 'SEPARATE_DPOS_FEE_STOCK')
    live = {nf: initial}
    fees = 0
    effects = selections['dpos_effects']
    need(effects and sum(e['action'] == 'RequestExit' for e in effects) == 1, 'ONE_REAL_REQUEST_EXIT')
    for effect in sorted(effects, key=lambda e: (by_tx[e['transaction']]['height'], by_tx[e['transaction']]['index'])):
        tx = identity(effect['transaction'])
        record = by_tx[tx]
        need(effect['action'] in ('Adopt', 'RequestExit') and effect['owner'] == 'validator3'
             and amount(effect['fee']) == amount(record['fee']), 'EXPLICIT_DPOS_ACTION')
        need(effect['action'] != 'RequestExit' or amount(effect['exit_atoms']) == 1, 'EXACT_PARTIAL_EXIT')
        inputs, outputs = effect['native_inputs'], effect['native_outputs']
        claims = [identity(n) for n in effect['claim_nullifiers']]
        input_nfs = []
        for note in inputs:
            _, note_nf, _ = _native_note(note)
            need(note['owner'] == 'validator3' and note_nf in live
                 and _native_note(live[note_nf]) == _native_note(note), 'DPOS_OWN_ORIGINAL_FEE_INPUT')
            input_nfs.append(note_nf)
        need(len(input_nfs + claims) == len(set(input_nfs + claims))
             and set(input_nfs + claims) == set(record['nullifiers']), 'DPOS_NULLIFIER_DOMAINS')
        need([_native_note(n)[0] for n in outputs] == record['outputs'], 'DPOS_ORDINARY_OUTPUTS')
        need(sum(amount(n['amount']) for n in inputs)
             == sum(amount(n['amount']) for n in outputs) + amount(effect['fee']), 'DPOS_SEPARATE_FEE_CONSERVATION')
        for note_nf in input_nfs:
            del live[note_nf]
        for index, note in enumerate(outputs):
            _, note_nf, _ = _native_note(note)
            need(note['owner'] == 'validator3' and note['origin'] == tx and note['index'] == index
                 and note_nf not in live, 'DPOS_OUTPUT_ORIGIN')
            live[note_nf] = note
        fees += amount(effect['fee'])
    final = stock['final_notes']
    need(len(final) == len(live) and {_native_note(n) for n in final} == {_native_note(n) for n in live.values()}
         and all(n['owner'] == 'validator3' and n['eligible'] is True and n['spent'] is False
                 and n['locked'] is False and n['nullifier'] not in replay['nullifiers_hex'] for n in final)
         and sum(amount(n['amount']) for n in final) + fees == 1000, 'CURRENT_DPOS_FEE_STOCK')
    return fees


def verify_native(replay, initial_snapshots, final_snapshots, journey, selections):
    """Join Fund/Claim/onward plus separately enumerated DPoS actions at F/F+1.

    journey.native_transactions is exactly [Fund, Claim, onward]. selections
    contains genesis_inputs, actual fund/claim captures, dpos_effects,
    dpos_fee_stock and validator_financial_owners. DPoS native note captures name
    validator3; claim_nullifiers are separate from its ordinary fee note inputs.
    """
    cut = amount(journey['checked_height'])
    need(replay['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and replay['height'] == cut
         and replay['signed_state_checkpoint']['signed_follow_on_height'] == cut + 1, 'SIGNED_FINAL_CUT')
    swap_ids = [identity(tx) for tx in journey['native_transactions']]
    dpos_ids = [identity(e['transaction']) for e in selections['dpos_effects']]
    expected = swap_ids + dpos_ids
    records, applied = replay['monetary_records'], replay['applied_transactions']
    need(len(swap_ids) == 3 and len(expected) == len(set(expected)) == len(records) == len(applied)
         and len(records) == amount(replay['operation_count'])
         and {r['transaction'] for r in records} == {r['transaction'] for r in applied} == set(expected),
         'EXACT_DECLARED_EFFECTS')
    by_tx = {r['transaction']: r for r in records}
    for record in records:
        actual = next(a for a in applied if a['transaction'] == record['transaction'])
        need((record['height'], record['index']) == (actual['height'], actual['index']), 'APPLIED_MONETARY_POSITION')
    ordered = [by_tx[tx] for tx in swap_ids]
    need([(r['height'], r['index']) for r in ordered] == sorted((r['height'], r['index']) for r in ordered)
         and all(amount(r['fee']) == 1 for r in ordered), 'THREE_ORDERED_SWAP_FEES')
    nullifiers = [identity(n) for r in records for n in r['nullifiers']]
    outputs = [identity(cm) for r in records for cm in r['outputs']]
    need(len(nullifiers) == len(set(nullifiers)) == amount(replay['spent_count'])
         and set(nullifiers) == set(replay['nullifiers_hex']), 'EXACT_DISTINCT_CONSUMPTIONS')
    need(len(outputs) == len(set(outputs)) and set(outputs) <= set(replay['commitments_hex']), 'OUTPUT_COMMITMENTS')
    need(len(initial_snapshots) == len(final_snapshots) == 3, 'THREE_OWNER_SNAPSHOTS')
    for snapshots in (initial_snapshots, final_snapshots):
        need([s['owner'] for s in snapshots] == list(OWNER_HANDLES), 'OWNER_ORDER')
        need(len({(s['height'], s['state_hash'], s['tree_root'], s['tree_size']) for s in snapshots}) == 1,
             'SHARED_OWNER_CUT')
    need(all(amount(s['payment_count']) == 0 for s in initial_snapshots), 'INITIAL_BEFORE_NATIVE_EFFECTS')
    need(all(s['height'] == cut and s['state_hash'] == replay['state_hash_hex']
             and s['tree_root'] == replay['root_hex'] and s['tree_size'] == replay['tree_size']
             and amount(s['payment_count']) == len(records)
             and amount(s['fee_holding']) == amount(replay['collected_fees_atomic']) for s in final_snapshots),
         'FINAL_REPLAY_OWNER_JOIN')
    initial_balances = [amount(s['balances'].get(CEC, 0)) for s in initial_snapshots]
    final_balances = [amount(s['balances'].get(CEC, 0)) for s in final_snapshots]
    need(initial_balances == [1000, 30, 70] and final_balances == [1039, 29, 29]
         and sum(initial_balances) == sum(final_balances) + 3 == 1100, 'SELECTED_ORDINARY_STOCK')
    genesis = selections['genesis_inputs']
    need(amount(genesis['selected_initial_atoms']) == 1100 and amount(genesis['genesis_issued']) == GENESIS_ATOMS,
         'AUTHENTICATED_GENESIS_STOCK')
    for actor, wanted, snapshot in zip(ACTORS, ([1000], [30], [30, 40]), initial_snapshots):
        notes = snapshot['notes']
        need(all(n['asset'] == CEC and n['eligible'] is True and n['spent'] is False and n['locked'] is False for n in notes)
             and sorted(amount(n['amount']) for n in notes) == wanted
             and {_native_note(n) for n in notes}
             == {(identity(n['commitment']), identity(n['nullifier']), amount(n['amount'])) for n in genesis[actor]},
             'INITIAL_NOTE_IDENTITY')
    notes = {}
    for actor, snapshot in zip(ACTORS, final_snapshots):
        for note in snapshot['notes']:
            cm, _, _ = _native_note(note)
            need(cm not in notes, 'UNIQUE_ORDINARY_NOTE')
            notes[cm] = actor, note
        eligible = [n for n in snapshot['notes'] if n['eligible'] is True]
        need(sum(amount(n['amount']) for n in eligible) == amount(snapshot['balances'].get(CEC, 0))
             and all(n['spent'] is False and n['locked'] is False for n in eligible), 'CURRENT_ELIGIBLE_BALANCE')
    fund, claim, onward = ordered
    need([len(r['outputs']) for r in ordered] == [2, 2, 1], 'EXACT_SWAP_OUTPUT_SHAPES')
    escrow, consumption = identity(journey['native_escrow_commitment']), identity(journey['native_escrow_consumption'])
    need(fund['outputs'][0] == escrow and escrow not in notes, 'ESCROW_NOT_ORDINARY_BALANCE')

    def output(record, index, actor, atoms, spent):
        owner, note = notes[record['outputs'][index]]
        need(owner == actor and note['origin'] == record['transaction'] and note['index'] == index
             and amount(note['amount']) == atoms and note['spent'] is spent and note['eligible'] is (not spent)
             and type(note['locked']) is bool and (spent or note['locked'] is False), 'ORIGINAL_OUTPUT_INTAKE')
        return note

    carol_change = output(fund, 1, 'carol', 29, False)
    payout = output(claim, 0, 'bob', 40, True)
    bob_change = output(claim, 1, 'bob', 29, False)
    received = output(onward, 0, 'alice', 39, False)
    carol_initial = {amount(n['amount']): n for n in genesis['carol']}
    bob_fee = genesis['bob'][0]
    need(set(fund['nullifiers']) == {carol_initial[40]['nullifier'], carol_initial[30]['nullifier']}
         and set(claim['nullifiers']) == {consumption, bob_fee['nullifier']}
         and onward['nullifiers'] == [payout['nullifier']]
         and payout['nullifier'] == journey['original_payout'], 'EXACT_ORIGINAL_INPUT_OUTPUT_CHAIN')
    for name, record, wanted in [('fund', fund, set(fund['nullifiers'])), ('claim', claim, {bob_fee['nullifier']})]:
        capture = selections[name]
        need(capture['transaction'] == record['transaction'] and len(capture['inputs']) == len(wanted)
             and set(capture['inputs']) == wanted and capture['trade_id'] == identity(journey['trade_id_hex']),
             'ACTUAL_FINANCIAL_INPUT_SELECTION')
    # Every original note remains associated with its owner, including spent fee stock.
    for actor in ACTORS:
        for original in genesis[actor]:
            owner, observed = notes[original['commitment']]
            need(owner == actor and _native_note(observed) == (original['commitment'], original['nullifier'], amount(original['amount']))
                 and observed['spent'] is (actor != 'alice'), 'RETAINED_ORIGINAL_NOTE')
    expected_notes = {n['commitment'] for actor in ACTORS for n in genesis[actor]}
    expected_notes.update(cm for r in ordered for cm in r['outputs'] if cm != escrow)
    need(set(notes) == expected_notes
         and len({n['nullifier'] for _, n in notes.values()}) == len(notes)
         and all(n['spent'] is (n['nullifier'] in replay['nullifiers_hex']) for _, n in notes.values()),
         'EXACT_CURRENT_ACTOR_NOTES')
    dpos_fees = _dpos_stock(replay, selections, by_tx)
    accounting = _staking(replay, selections, records)
    need(accounting['all_fees'] == 3 + dpos_fees, 'SEPARATE_FEE_DOMAINS')
    for before, after in zip(initial_snapshots, final_snapshots):
        need(before['supplies']['tokens'] == after['supplies']['tokens']
             and after['supplies']['records_sha256'] == replay['registry_records_sha256_hex']
             and {k: str(v) for k, v in after['supplies']['native'].items()}
             == {k: str(v) for k, v in replay['native_supply'].items()}, 'REGISTRY_SUPPLY_JOIN')
        need(all(amount(v) == 0 for a, v in after['balances'].items() if a != CEC), 'NO_UNRELATED_ACTOR_ASSET')
    return dict(status='PASS', scope='S18 selected native stock, exact effects and staking joins only',
                checked_height=cut, signed_successor=cut + 1, trade_id_hex=journey['trade_id_hex'],
                native_backing=dict(native_funding_transaction_id_hex=swap_ids[0], native_escrow_commitment_hex=escrow,
                    native_consumption_hex=consumption, native_consumed_by_transaction_id_hex=swap_ids[1]),
                initial_balances=dict(zip(ACTORS, initial_balances)), final_balances=dict(zip(ACTORS, final_balances)),
                swap_fees=3, dpos_fees=dpos_fees, fee_accounting=accounting,
                output_associations=dict(carol_change=carol_change, payout=payout, bob_change=bob_change, alice_received=received),
                monetary_records=records, applied_transactions=applied, native_supply=replay['native_supply'],
                genesis_partition=replay['genesis_partition'], signed_checkpoint=replay['signed_state_checkpoint'])


def verify_bitcoin(core, setup, terminal_receipts, owner_observations, ceiling, owner_mapping):
    """Reuse exact BTC bytes/accounting after joining the actual actor handles.

    owner_mapping is the captured ordered [alice,bob,carol] owner inventory:
    [{actor, owner, index}], with maintained native handles p/q/r and indices0/1/2.
    The underlying BTC route is unchanged: exact Fund and Claim, retained Refund
    reserve, dynamic setup transaction fees and the original two independent keys.
    """
    need(owner_mapping == [dict(actor=actor, owner=owner, index=index)
                           for index, (actor, owner) in enumerate(zip(ACTORS, OWNER_HANDLES))],
         'BTC_ACTUAL_OWNER_MAPPING')
    return bitcoin.verify_bitcoin(core, setup, terminal_receipts, owner_observations, ceiling)
