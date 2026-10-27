"""Focused, composed S01 traces. Literal expectations are independent seed vectors.

Synthetic fixture predicates do not establish real evidence authentication or
persistent atomicity. Refusals compare the complete in-memory model state.
"""
from copy import deepcopy
from dataclasses import replace
from fractions import Fraction as F
import unittest

from model import (Block, Evidence, Model, Refusal, allocate, uint, GENESIS,
                   REWARD, PAYING_BLOCKS, SUBSIDY_CAP, LIFETIME, U64, U128,
                   WEEK, EVIDENCE_AGE)

MODELS = []


def model(liquid, **kwargs):
    result = Model(liquid, **kwargs)
    MODELS.append(result)
    return result


def reward(m, height, fee, *, now=None, subsidy=0, powers=None, finalized=True):
    block = Block(m.context, 'block-' + str(height), height,
                  height if now is None else now,
                  m.effective if powers is None else powers, finalized)
    m.register_block(block)
    m.hold_fee('fees', block, fee)
    result = m.settle(block, fee, subsidy)
    return block, result


def tearDownModule():
    print('S01 focused arithmetic maxima: numerator_bits=%d denominator_bits=%d' % (
        max((m.max_numerator_bits for m in MODELS), default=0),
        max((m.max_denominator_bits for m in MODELS), default=0)))


class Accounting(unittest.TestCase):
    def refuses(self, m, operation, *args, **kwargs):
        before = deepcopy(m.__dict__)
        with self.assertRaises(Refusal):
            operation(*args, **kwargs)
        self.assertEqual(m.__dict__, before, 'refusal changed model state')

    def assert_conserved(self, m):
        m.check()
        self.assertEqual(sum(m.liquid.values()) + m.external + m.escrow + m.treasury,
                         GENESIS + m.issued_subsidy)

    def pool(self, backing=100, rate=F(0), operator='operator', **kwargs):
        m = model({'alice': backing, 'fees': 1000}, paid_count=PAYING_BLOCKS,
                  effective=(('A', backing),), **kwargs)
        m.add_pool('A', operator, rate)
        m.seed('alice', 'alice', 'A', backing)
        return m

    def test_A01_funded_sources_separate_rounding_replay_and_refusals(self):
        m = model({'alice': 3, 'fees': 2}, effective=(('A', 1), ('B', 1), ('C', 1)))
        for name in 'ABC':
            m.add_pool(name, 'op' + name)
            m.seed(name, 'alice', name, 1)
        block = Block(m.context, 'first-finalized', 1, 10, m.effective)
        m.register_block(block)
        m.hold_fee('fees', block, 1)
        self.assertEqual(m.liquid['fees'], 1)
        self.assertEqual(m.issued_subsidy, 0)
        result = m.settle(block, 1, 4_000_000)
        self.assertEqual(result, ((('A', 1), ('B', 0), ('C', 0)),
                                  (('A', 1_333_334), ('B', 1_333_333), ('C', 1_333_333))))
        self.assertEqual(tuple(m.backing(p) - 1 for p in 'ABC'),
                         (1_333_335, 1_333_333, 1_333_333))
        self.assertEqual(allocate(4_000_001, (('A', 1), ('B', 1), ('C', 1))),
                         {'A': 1_333_334, 'B': 1_333_334, 'C': 1_333_333})
        self.assertEqual(m.issued_subsidy, 4_000_000)
        self.assertEqual(m.collected_fees, 1)
        before = deepcopy(m.__dict__)
        self.assertEqual(m.settle(block, 1, REWARD), result)
        self.assertEqual(m.__dict__, before)
        self.refuses(m, m.hold_fee, 'fees', block, 1)
        self.refuses(m, m.settle, block, 2, REWARD)
        self.refuses(m, m.settle, replace(block, context='other'), 1, REWARD)
        self.refuses(m, m.settle, replace(block, identity='other'), 1, REWARD)
        self.refuses(m, m.register_block, replace(block, powers=(('A', 2),)))
        newer = Block(m.context, 'next', 2, 11, m.effective)
        m.register_block(newer)
        self.refuses(m, m.settle, newer, m.collected_fees, REWARD)
        self.refuses(m, m.settle, newer, 0, REWARD + 1)  # fee-as-issuance
        wrong = Block(m.context, 'wrong-authority', 3, 12, (('A', 1),))
        self.refuses(m, m.register_block, wrong)
        self.refuses(m, m.settle, wrong, 0, REWARD)
        self.assert_conserved(m)

    def test_A01_commission_existing_operator_and_boundaries(self):
        for rate, expected_old, expected_commission, expected_shares in (
                (F(0), 110, 0, 0), (F(1, 10), 109, 1, F(100, 109)),
                (F(1), 100, 10, 10)):
            with self.subTest(rate=rate):
                m = model({'alice': 80, 'operator': 20, 'fees': 10},
                          paid_count=PAYING_BLOCKS, effective=(('A', 100),))
                m.add_pool('A', 'operator', rate)
                m.seed('alice', 'alice', 'A', 80)
                m.seed('operator-old', 'operator', 'A', 20)
                reward(m, 1, 10)
                self.assertEqual(m.backing('A'), 110)
                self.assertEqual(m.positions['alice'].value, F(expected_old * 4, 5))
                self.assertEqual(m.positions['operator-old'].value, F(expected_old, 5))
                commissions = [p for key, p in m.positions.items() if key.startswith('commission:')]
                self.assertEqual(sum((p.value for p in commissions), F(0)), expected_commission)
                self.assertEqual(sum((p.shares for p in commissions), F(0)), expected_shares)
                self.assert_conserved(m)
        m = self.pool(rate=F(1, 10))
        b = Block(m.context, 'bad-commission', 1, 1, m.effective)
        m.register_block(b)
        m.hold_fee('fees', b, 10)
        for claim in (11, 10, -1, F(1, 2)):
            self.refuses(m, m.settle, b, 10, 0, commission_claims={'A': claim})
        m.settle(b, 10, 0, commission_claims={'A': 1})
        self.assertEqual(m.backing('A'), 110)
        for rate in (-1, F(11, 10), 0.1):
            self.refuses(m, m.add_pool, 'bad-rate', 'operator', rate)

    def test_A01_subsidy_counts_provisional_and_interface_boundaries(self):
        for count, next_count, issued in ((0, 1, 4_000_000),
                (1, 2, 8_000_000), (199_999_999, 200_000_000, 800_000_000_000_000),
                (200_000_000, 200_000_000, 800_000_000_000_000)):
            with self.subTest(count=count):
                m = model({'alice': 1, 'fees': 1}, paid_count=count, effective=(('A', 1),))
                m.add_pool('A', 'operator')
                m.seed('alice', 'alice', 'A', 1)
                reward(m, 1, 1, subsidy=REWARD if count < PAYING_BLOCKS else 0)
                self.assertEqual((m.paid_count, m.issued_subsidy), (next_count, issued))
                self.assertLessEqual(m.issued_subsidy, SUBSIDY_CAP)
                self.assertLessEqual(GENESIS + m.issued_subsidy, LIFETIME)
                self.assert_conserved(m)
        for kwargs in ({'paid_count': -1}, {'paid_count': PAYING_BLOCKS + 1},
                       {'paid_count': 1, 'issued_subsidy': 0}, {'precision': 1},
                       {'issued_subsidy': U128 + 1}):
            with self.assertRaises(Refusal):
                Model({}, **kwargs)
        m = self.pool()
        b = Block(m.context, 'provisional', 1, 1, m.effective, False)
        m.register_block(b)
        self.refuses(m, m.hold_fee, 'fees', b, 1)
        self.refuses(m, m.settle, b, 0, 0)
        for value in (-1, U64 + 1, True, F(1, 2)):
            self.refuses(m, m.queue_deposit, 'bad', 'fees', 'A', value)
            self.refuses(m, m.hold_fee, 'fees', b, value)
        self.refuses(m, m.queue_deposit, 'zero', 'fees', 'A', 0)
        self.refuses(m, m.settle, b, U128 + 1, 0)
        self.assertEqual(uint(U64, U64), U64)
        self.assertEqual(uint(U128), U128)
        with self.assertRaises(Refusal):
            uint(U128 + 1)
        self.refuses(m, m.register_block, Block(m.context, 'empty', 2, 2, ()))
        self.assertEqual(m.issued_subsidy, PAYING_BLOCKS * REWARD)

    def test_A02_H_H1_H2_old_entitlement_and_deferred_growth(self):
        m = model({'alice': 100, 'entrant': 30, 'fees': 20}, paid_count=PAYING_BLOCKS,
                  effective=(('A', 100),))
        m.add_pool('A', 'operator')
        m.seed('old', 'alice', 'A', 100)
        m.split('old', 'alice', 'exit', 20)
        m.request_exit('exit', 'alice', 100)
        m.queue_deposit('entry', 'entrant', 'A', 30)
        plan = m.snapshot(240, 100, ('A',))
        self.assertEqual(plan.powers, (('A', 110),))
        self.assertEqual(m.effective, (('A', 100),))
        self.assertNotIn('entry', m.positions)
        self.refuses(m, m.activate, plan, 241, 100)
        self.refuses(m, m.snapshot, 240, 100, ('A',))
        self.refuses(m, m.split, 'exit', 'alice', 'captured', 1)
        self.refuses(m, m.redeem, 'exit', 'alice', 20, 100)
        reward(m, 241, 10, now=101)
        self.assertEqual(m.positions['exit'].value, 22)
        self.assertEqual(m.positions['old'].value, 88)
        self.assertEqual(m.pending['entry'].amount, 30)
        self.assertNotIn('entry', m.positions)
        self.assertEqual(m.activate(plan, 242, 102), (('A', 110),))
        self.assertEqual(m.positions['exit'].status, 'exit')
        self.assertEqual(m.positions['exit'].value, 22)
        self.assertEqual(m.positions['entry'].shares, F(300, 11))
        self.assertEqual(m.shares('A'), F(1180, 11))
        self.assertEqual(m.backing('A'), 118)
        self.assertEqual(m.deferred_power('A'), 8)
        self.refuses(m, m.activate, plan, 242, 102)
        self.refuses(m, m.redeem, 'exit', 'alice', 22, 103)
        reward(m, 242, 10, now=103)
        self.assertEqual(m.positions['exit'].value, 22)
        self.assertEqual(m.positions['entry'].value, F(1920, 59))
        next_plan = m.snapshot(244, 104, ('A',))
        self.assertEqual(next_plan.powers, (('A', 128),))
        self.assert_conserved(m)

    def test_finalized_phase_ordering_refuses_backdated_or_unsettled_changes(self):
        m = self.pool()
        b = Block(m.context, 'held-H', 240, 100, m.effective)
        m.register_block(b)
        self.refuses(m, m.request_exit, 'alice', 'alice', 100)
        self.refuses(m, m.split, 'alice', 'alice', 'piece', 20)
        self.refuses(m, m.exposure, 'A', 240, 100, 'key')
        self.refuses(m, m.snapshot, 240, 100, ('A',))
        m.hold_fee('fees', b, 10)
        m.settle(b, 10, 0)
        self.refuses(m, m.exposure, 'A', 239, 100, 'old-key')
        self.refuses(m, m.register_block,
                     Block(m.context, 'backdated-height', 239, 100, m.effective))
        self.refuses(m, m.register_block,
                     Block(m.context, 'backdated-time', 241, 99, m.effective))
        m.exposure('A', 240, 100, 'key')
        self.assert_conserved(m)

    def test_A02_direct_transfer_preserves_H1_source_entitlement(self):
        m = model({'alice': 100, 'bob': 100, 'fees': 20}, paid_count=PAYING_BLOCKS,
                  effective=(('A', 100), ('B', 100)))
        for pool, owner in (('A', 'alice'), ('B', 'bob')):
            m.add_pool(pool, 'op' + pool)
            m.seed(owner, owner, pool, 100)
        m.split('alice', 'alice', 'moving', 20)
        m.request_move('moving', 'alice', 'B', 100)
        plan = m.snapshot(240, 100, ('A', 'B'))
        self.assertEqual(plan.powers, (('A', 80), ('B', 120)))
        reward(m, 241, 20, now=101)
        self.assertEqual(m.positions['moving'].value, 22)
        self.assertEqual(m.positions['moving'].pool, 'A')
        m.activate(plan, 242, 102)
        self.assertEqual(m.positions['moving'].pool, 'B')
        self.assertEqual(m.positions['moving'].shares, 20)
        self.assertEqual((m.backing('A'), m.backing('B')), (88, 132))
        self.assertEqual((m.deferred_power('A'), m.deferred_power('B')), (8, 12))
        self.assertEqual(sum(p.value for p in m.positions.values()), 220)
        self.refuses(m, m.request_move, 'moving', 'alice', 'A', 103)
        self.assert_conserved(m)

    def test_A02_candidate_backing_final_guard_and_exiting_self_bond(self):
        m = model({'operator': 100, 'candidate': 30, 'fees': 0},
                  paid_count=PAYING_BLOCKS, effective=(('A', 100),))
        m.add_pool('A', 'operator', minimum=100)
        m.add_pool('C', 'candidate', minimum=30)
        m.seed('self', 'operator', 'A', 100)
        m.queue_deposit('pending-self', 'candidate', 'C', 30)
        self.assertEqual(m.self_bond('C'), 0)
        self.refuses(m, m.exposure, 'C', 239, 100, 'candidate-key')
        plan = m.snapshot(240, 100, ('A', 'C'))
        self.assertEqual(plan.powers, (('A', 100), ('C', 30)))
        self.assertEqual(m.effective, (('A', 100),))
        self.assertEqual(m.self_bond('C'), 0)
        m.activate(plan, 242, 101)
        self.assertEqual(m.self_bond('C'), 30)
        self.assertEqual(m.backing('C'), 30)
        m.request_exit('self', 'operator', 102)
        self.refuses(m, m.snapshot, 243, 102, ('A', 'C'))
        # A second candidate can be selected on committed backing, then fail its guard.
        n = model({'candidate': 60}, paid_count=PAYING_BLOCKS, effective=(('C', 30),))
        n.add_pool('C', 'candidate', minimum=30)
        n.seed('prior-self', 'candidate', 'C', 30)
        n.queue_deposit('pending', 'candidate', 'C', 30)
        n.exposure('C', 239, 100, 'candidate-key')
        p = n.snapshot(240, 100, ('C',))
        evidence = Evidence(n.context, 'C', 239, 'candidate-key', 'duplicate-vote', 'e')
        n.select_evidence((evidence,), 101, height=241, identity='candidate-batch')
        self.assertEqual(n.collect_penalty('C', evidence), F(3, 2))
        self.assertEqual(n.positions['prior-self'].value, F(57, 2))
        self.refuses(n, n.activate, p, 242, 102)
        self.assertIn('pending', n.pending)
        self.assertNotIn('pending', n.positions)
        self.assertEqual(n.effective, (('C', 30),))
        self.assertEqual(n.plan.powers, (('C', 60),))
        under = model({'candidate': 30})
        under.add_pool('C', 'candidate', minimum=31)
        under.queue_deposit('pending', 'candidate', 'C', 30)
        self.refuses(under, under.snapshot, 240, 100, ('C',))

    def liability_trace(self, growth=False):
        m = model({'alice': 4000, 'entrant': 1000, 'bob': 1000, 'fees': 50},
                  paid_count=PAYING_BLOCKS, effective=(('A', 4000), ('B', 1000)))
        m.add_pool('A', 'opA')
        m.add_pool('B', 'opB')
        m.seed('historical', 'alice', 'A', 4000)
        m.seed('destination', 'bob', 'B', 1000)
        m.exposure('A', 9, 0, 'old-key')
        m.exposure('A', 10, 0, 'source-key')
        m.split('historical', 'alice', 'moving', 2000)
        m.queue_deposit('late', 'entrant', 'A', 1000)
        m.request_move('moving', 'alice', 'B', 1)
        plan = m.snapshot(10, 1, ('A', 'B'))
        reward(m, 11, 50 if growth else 0, now=2)
        m.activate(plan, 12, 3)
        return m

    def source_reference(self, m):
        a = Evidence(m.context, 'A', 10, 'source-key', 'light-client-attack', 'z')
        b = Evidence(m.context, 'A', 10, 'source-key', 'duplicate-vote', 'a')
        return a, b

    def test_A03_historical_retained_moved_exit_and_late_entrant(self):
        m = self.liability_trace()
        m.split('moving', 'alice', 'exit-part', 500)
        self.assertEqual(m.positions['moving'].bases[('A', 10)], 1500)
        self.assertEqual(m.positions['exit-part'].bases[('A', 10)], 500)
        self.refuses(m, m.request_move, 'moving', 'alice', 'A', 4)
        m.request_exit('exit-part', 'alice', 4)
        plan = m.snapshot(13, 4, ('A', 'B'))
        m.activate(plan, 15, 5)
        a, reference = self.source_reference(m)
        self.assertEqual(m.select_evidence((a, reference), 6, height=16, identity='source-batch'), (('A', reference),))
        maturity = m.positions['exit-part'].mature_at
        self.refuses(m, m.redeem, 'exit-part', 'alice', 500, maturity)
        self.assertEqual(m.collect_penalty('A', reference), 200)
        self.assertEqual(m.positions['historical'].value, 1900)
        self.assertEqual(m.positions['moving'].value, 1425)
        self.assertEqual(m.positions['exit-part'].value, 475)
        self.assertEqual(m.positions['late'].value, 1000)
        self.assertEqual(m.treasury, 200)
        self.refuses(m, m.collect_penalty, 'A', reference)
        self.refuses(m, m.redeem, 'exit-part', 'alice', 475, maturity, valid_hold=True)
        m.redeem('exit-part', 'alice', 475, maturity)
        self.assertNotIn('exit-part', m.positions)
        self.refuses(m, m.redeem, 'exit-part', 'alice', 475, maturity)
        self.assert_conserved(m)

    def test_A03_growth_overlap_fractional_carry_and_fixed_event_reference(self):
        m = self.liability_trace(growth=True)
        self.assertEqual(m.positions['historical'].value, 2020)
        self.assertEqual(m.positions['moving'].value, 2020)
        m.exposure('B', 13, 4, 'destination-key')
        a, reference = self.source_reference(m)
        m.select_evidence((a, reference), 5, height=14, identity='source-batch')
        before = deepcopy(m.__dict__)
        m.select_evidence((reference, a), 5, height=14, identity='source-batch')
        self.assertEqual(m.__dict__, before)  # finalized replay ignores gossip order
        self.refuses(m, m.select_evidence, (reference,), 5,
                     height=14, identity='source-batch')
        self.refuses(m, m.select_evidence, (reference,), 5,
                     height=15, identity='provisional-batch', finalized=False)
        self.refuses(m, m.select_evidence,
                     (reference, replace(reference, category='light-client-attack')), 5,
                     height=15, identity='conflicting-evidence-ids')
        other = self.liability_trace(growth=True)
        other.select_evidence(tuple(reversed(self.source_reference(other))), 5,
                              height=14, identity='source-batch')
        self.assertEqual(m.events['A'].reference, other.events['A'].reference)
        earlier = Evidence(m.context, 'A', 9, 'old-key', 'duplicate-vote', 'earlier')
        m.select_evidence((earlier,), 6, height=15, identity='later-earlier-offense')
        self.assertEqual(m.events['A'].reference, reference)
        m.exposure('A', 16, 6, 'rotated-key')
        rotated = Evidence(m.context, 'A', 16, 'rotated-key', 'light-client-attack', 'rotated')
        m.select_evidence((rotated,), 7, height=17, identity='rotated-batch')
        self.assertEqual(m.events['A'].reference, reference)
        self.refuses(m, m.collect_penalty, 'A', earlier)
        for invalid in (replace(reference, key='wrong'), replace(reference, context='other'),
                        replace(reference, height=float(reference.height)),
                        replace(reference, valid=False)):
            self.refuses(m, m.select_evidence, (invalid,), 7, height=18, identity='invalid')
        destination = Evidence(m.context, 'B', 13, 'destination-key', 'duplicate-vote', 'dest')
        m.select_evidence((destination,), 7, height=18, identity='destination-batch')
        self.assertEqual(m.collect_penalty('A', reference), 200)
        self.assertEqual(m.positions['historical'].value, 1920)  # principal basis excludes growth
        self.assertEqual(m.positions['moving'].value, 1920)
        self.assertEqual(m.positions['late'].value, 1000)
        self.assertEqual(m.collect_penalty('B', destination), F(303, 2))
        self.assertEqual(m.positions['moving'].value, 1819)
        self.assertEqual(m.positions['destination'].value, F(1919, 2))
        self.assertEqual((m.treasury, m.treasury_carry), (351, F(1, 2)))
        self.assertEqual(len(m.events), 2)
        self.refuses(m, m.collect_penalty, 'B', destination)
        self.refuses(m, m.select_evidence, (reference,), EVIDENCE_AGE + 1,
                     height=19, identity='late-batch')
        self.assert_conserved(m)

    def test_A04_owned_commission_carries_split_merge_and_growth(self):
        m = model({'alice': 80, 'operator': 20, 'entrant': 30, 'fees': 3},
                  paid_count=PAYING_BLOCKS, effective=(('A', 100),))
        m.add_pool('A', 'operator', F(1, 3))
        m.seed('alice', 'alice', 'A', 80)
        m.seed('operator', 'operator', 'A', 20)
        reward(m, 1, 1)
        commission = 'commission:block-1:A'
        self.assertEqual((m.positions[commission].value, m.positions[commission].shares),
                         (F(1, 3), F(50, 151)))
        before = deepcopy(m.positions[commission])
        m.split(commission, 'operator', 'half', F(25, 151))
        m.split('half', 'operator', 'quarter', F(25, 302))
        self.assertEqual(sum(m.positions[k].value for k in (commission, 'half', 'quarter')), F(1, 3))
        m.merge('half', 'quarter', 'operator')
        m.merge(commission, 'half', 'operator')
        self.assertEqual(m.positions[commission], before)
        self.refuses(m, m.merge, commission, 'alice', 'operator')
        reward(m, 2, 1)
        self.assertEqual(m.backing('A'), 102)
        self.assertEqual(sum(p.value for p in m.positions.values() if p.owner == 'operator'),
                         F(19030, 909))
        self.assertEqual(m.positions['commission:block-2:A'].value, F(1, 3))
        self.refuses(m, m.split, commission, 'operator', 'half', F(1, 1000))
        old_carry = deepcopy(m.positions[commission])
        m.queue_deposit('entry', 'entrant', 'A', 30)
        plan = m.snapshot(3, 3, ('A',))
        m.activate(plan, 5, 5)
        self.assertEqual(m.positions[commission], old_carry)
        self.assertEqual(m.positions['entry'].value, 30)
        reward(m, 6, 1)
        self.assertEqual(m.positions['entry'].value, F(995, 33))
        self.assertEqual(m.positions['commission:block-6:A'].value, F(1, 3))
        self.assert_conserved(m)

    def test_A04_exposed_split_orders_cannot_erase_or_multiply_liability(self):
        m = self.liability_trace()
        before = deepcopy(m.positions['moving'])
        m.split('moving', 'alice', 'piece', 600)
        m.split('piece', 'alice', 'small', 200)
        self.assertEqual(sum(m.positions[k].value for k in ('moving', 'piece', 'small')), 2000)
        self.assertEqual(sum(m.positions[k].bases[('A', 10)] for k in ('moving', 'piece', 'small')), 2000)
        m.merge('moving', 'small', 'alice')
        m.merge('moving', 'piece', 'alice')
        self.assertEqual(m.positions['moving'], before)
        self.refuses(m, m.request_move, 'moving', 'alice', 'A', 4)
        _, reference = self.source_reference(m)
        m.select_evidence((reference,), 4, height=13, identity='source-batch')
        self.assertEqual(m.collect_penalty('A', reference), 200)
        self.assertEqual(m.positions['moving'].value, 1900)
        self.refuses(m, m.split, 'moving', 'alice', 'small', 1)  # consumed ID cannot be restored
        self.assert_conserved(m)

    def test_A04_final_position_preserves_prior_segregated_reserve(self):
        m = model({'alice': 1000, 'bob': 200, 'candidate': 1},
                  paid_count=PAYING_BLOCKS, effective=(('B', 1),))
        m.add_pool('A', 'alice')
        m.add_pool('B', 'candidate')
        m.seed('final', 'alice', 'A', 1000)
        m.seed('prior', 'bob', 'A', 200, status='exit', mature_at=WEEK)
        m.seed('candidate', 'candidate', 'B', 1)
        self.assertEqual(m.backing('A'), 1000)  # inactive funded pool, not empty
        m.request_exit('final', 'alice', 10)
        self.assertEqual(m.positions['final'].mature_at, WEEK + 10)
        self.assertEqual((m.backing('A'), m.backing('A', 'exit')), (0, 1200))
        self.refuses(m, m.redeem, 'final', 'alice', 1200, WEEK + 10)
        self.refuses(m, m.redeem, 'final', 'alice', 1000, WEEK + 9)
        m.redeem('final', 'alice', 1000, WEEK + 10)
        self.assertEqual(m.positions['prior'].value, 200)
        self.assertEqual(m.escrow, 201)
        self.refuses(m, m.redeem, 'final', 'alice', 1, WEEK + 10)
        m.redeem('prior', 'bob', 200, WEEK + 10)
        self.assertEqual(m.liquid['bob'], 200)
        self.assertEqual(m.escrow, 1)
        self.refuses(m, m.seed, 'final', 'alice', 'A', 1000)
        self.assert_conserved(m)

    def test_A04_fractional_final_claims_retain_each_owner_residual(self):
        m = model({'alice': 100, 'candidate': 1, 'fees': 1},
                  paid_count=PAYING_BLOCKS, effective=(('A', 100),))
        m.add_pool('A', 'operator', F(1, 3))
        m.add_pool('B', 'candidate')
        m.seed('alice', 'alice', 'A', 100)
        m.seed('candidate', 'candidate', 'B', 1)
        reward(m, 1, 1)
        commission = 'commission:block-1:A'
        m.request_exit('alice', 'alice', 2)
        m.request_exit(commission, 'operator', 2)
        plan = m.snapshot(2, 2, ('B',))
        m.activate(plan, 4, 4)
        self.assertEqual(m.redeem('alice', 'alice', 100, WEEK + 4), F(2, 3))
        self.assertEqual(m.positions[commission].value, F(1, 3))
        self.assertEqual(m.positions['alice'].value, F(2, 3))
        self.assertEqual(m.escrow, 2)  # candidate 1 plus two separately owned residuals
        self.assertEqual((m.treasury, m.treasury_carry), (0, 0))
        self.refuses(m, m.redeem, 'alice', 'alice', 1, WEEK + 4)
        self.refuses(m, m.redeem, commission, 'operator', 1, WEEK + 4)
        self.refuses(m, m.merge, commission, 'alice', 'operator')
        self.assert_conserved(m)

    def test_A02_inactive_exit_keeps_request_maturity_across_reactivation(self):
        m = model({'alice': 100, 'entrant': 30, 'candidate': 1},
                  paid_count=PAYING_BLOCKS, effective=(('B', 1),))
        m.add_pool('A', 'operator')
        m.add_pool('B', 'candidate')
        m.seed('old', 'alice', 'A', 100)
        m.seed('candidate', 'candidate', 'B', 1)
        m.request_exit('old', 'alice', 100)
        self.assertEqual(m.positions['old'].mature_at, 100 + WEEK)
        m.queue_deposit('entry', 'entrant', 'A', 30)
        plan = m.snapshot(240, 101, ('A', 'B'))
        self.assertEqual(plan.powers, (('A', 30), ('B', 1)))
        m.activate(plan, 242, 102)
        self.assertEqual(m.positions['old'].status, 'exit')
        self.assertEqual(m.positions['old'].mature_at, 100 + WEEK)
        self.assertEqual(m.backing('A'), 30)
        self.refuses(m, m.redeem, 'old', 'alice', 100, 100 + WEEK - 1)
        self.refuses(m, m.redeem, 'old', 'alice', 100, 99)  # backdated time
        m.redeem('old', 'alice', 100, 100 + WEEK)
        self.assert_conserved(m)

    def test_A04_zero_backed_legacy_book_refuses_fresh_value_atomically(self):
        m = model({'legacy': 1, 'fresh': 30}, effective=(('A', 1),))
        m.add_pool('A', 'operator')
        m.add_pool('empty', 'other')
        m.seed('legacy', 'legacy', 'A', 1)
        m.exposure('A', 1, 0, 'legacy-key')
        # Explicit balanced pathological opening fixture, not a production loss path.
        m.positions['legacy'].value = F(0)
        m.escrow -= 1
        m.liquid['legacy'] += 1
        m.check()
        self.assertEqual(m.shares('A'), 1)
        self.assertEqual(m.backing('A'), 0)
        self.refuses(m, m.queue_deposit, 'fresh', 'fresh', 'A', 30)
        self.assertEqual(m.positions['legacy'].value, 0)
        evidence = Evidence(m.context, 'A', 1, 'legacy-key', 'duplicate-vote', 'legacy-offense')
        m.select_evidence((evidence,), 0, height=2, identity='legacy-batch')
        self.refuses(m, m.collect_penalty, 'A', evidence)  # no negative backing
        self.assertFalse(m.events['A'].collected)
        m.queue_deposit('fresh', 'fresh', 'empty', 30)
        plan = m.snapshot(3, 1, ('empty',))
        # A depleted unrelated book must not prevent a safe empty-book activation.
        m.activate(plan, 5, 3)
        self.assertEqual(m.positions['fresh'].shares, 30)
        self.assertEqual(m.positions['legacy'].value, 0)
        self.assert_conserved(m)


if __name__ == '__main__':
    unittest.main()
