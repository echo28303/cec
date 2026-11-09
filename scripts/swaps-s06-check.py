#!/usr/bin/env python3
"""Service-free scheduling checks; these do not establish ETH/native delivery."""
import copy
import importlib.machinery
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import tempfile
import time
import unittest
from unittest import mock

source = Path(__file__).with_name('swaps-s06.py')
spec = importlib.util.spec_from_loader('swaps_s06_driver_check',importlib.machinery.SourceFileLoader('swaps_s06_driver_check',str(source)))
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class DriverChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.previous_root = driver.ROOT
        driver.ROOT = Path(self.temp.name)
        (driver.ROOT/'results').mkdir()

    def tearDown(self):
        driver.ROOT = self.previous_root
        self.temp.cleanup()

    def plan(self,value):
        path = driver.ROOT/f'plan-{time.time_ns()}.json'
        driver.save(path,value)
        return driver.policy(path)

    def test_finite_plan_and_exact_u128_refusals(self):
        self.plan(driver.default_plan())
        for field,value in (('external_atoms',str(2**128)),('external_atoms','1e17'),
                            ('external_atoms','01'),('external_atoms',100),('epoch_blocks',240)):
            selected = driver.default_plan()
            selected[field] = value
            with self.assertRaises(RuntimeError): self.plan(selected)
        selected = driver.default_plan()
        selected['prospective_budget']['cleanup'] += 1
        with self.assertRaises(RuntimeError): self.plan(selected)

    def test_current_route_is_fresh_r3_and_fast_five(self):
        self.assertEqual(self.previous_root,driver.C/'.local/CEC-SWAPS/S06/r3')
        self.assertEqual(driver.default_plan()['epoch_blocks'],5)
        self.assertEqual(driver.default_plan()['controller_seconds'],14400)
        self.assertEqual(driver.default_plan()['cleanup_reserve_seconds'],480)

    def test_parent_cannot_be_reenrolled(self):
        journey = driver.Journey.__new__(driver.Journey)
        journey.plan = driver.default_plan()
        journey.capture = SimpleNamespace()
        journey.enroll_parent()
        retained = (driver.ROOT/'controller-parent.json').read_bytes()
        with self.assertRaisesRegex(RuntimeError,'FRESH_CONTROLLER_ONCE'): journey.enroll_parent()
        self.assertEqual((driver.ROOT/'controller-parent.json').read_bytes(),retained)

    def test_tail_budget_includes_intakes_and_completion_before_funding(self):
        journey = driver.Journey.__new__(driver.Journey)
        journey.plan = driver.default_plan()
        journey.total_deadline_ns = 14401*10**9
        timing = dict(quote_expiry=3101,last_new_exposure=3401)
        with mock.patch.object(driver.time,'time',return_value=100), \
             mock.patch.object(driver.time,'monotonic_ns',return_value=10**9):
            journey.require_tail_budget(timing)
            timing['quote_expiry'] = 3099
            with self.assertRaisesRegex(RuntimeError,'QUOTE_HAS_FUND_INTAKES_IMPORT_AND_ETH_FUND_BUDGET'):
                journey.require_tail_budget(timing)
            timing['quote_expiry'] = 3101
            journey.total_deadline_ns = 9001*10**9
            with self.assertRaisesRegex(RuntimeError,'REMAINING_COMPLETE_TAIL_AND_CLEANUP_BUDGET'):
                journey.require_tail_budget(timing)
            # The disclosure boundary preserves its protective tail allowance;
            # the real adapter still owns signed reveal/backing-time checks.
            journey.require_tail_budget(timing,disclosure=True)

    def test_readiness_catches_up_before_window_and_refuses_races(self):
        def tag(height): return (height.to_bytes(8,'little')+bytes([height])*32).hex()
        def statuses(height,ready=False):
            return [dict(consensus_ready=True,financial_ready=ready,sealed=False,
                pending_transition_id_hex=None,pending_transition_b64=None,
                effective_authority_hex=tag(height),financial_authority_hex=tag(height if ready else 1)) for _ in range(4)]
        for case in ('success','history-race','final-race','expired-before-work','expires-during-status',
                     'before-transient','persistent-false','after-transient'):
            with self.subTest(case=case):
                journey = driver.Journey.__new__(driver.Journey)
                journey.capture = SimpleNamespace(deadline_ns=300*10**9)
                journey.recovery_deadline_ns = 250*10**9
                journey.run = SimpleNamespace(manifest={'validators':list(range(4))})
                clock = [200*10**9 if case == 'expired-before-work' else 1]
                banks = [statuses(72,case == 'expires-during-status'),statuses(77),statuses(77),statuses(82),
                         statuses(87 if case == 'history-race' else 82),
                         statuses(87 if case == 'final-race' else 82,case != 'final-race')]
                if case in ('before-transient','persistent-false'):
                    banks[4][0]['consensus_ready'] = False
                    if case == 'before-transient': banks.insert(5,statuses(82))
                    else: banks = banks[:5]
                if case == 'after-transient':
                    banks[5][0]['consensus_ready'] = False
                    banks.append(statuses(82,True))
                events,failures,calls = [],[],[0]
                def control(node,kind):
                    self.assertEqual(kind,'status')
                    row = banks[min(calls[0]//4,len(banks)-1)][node]
                    calls[0] += 1
                    if case == 'expires-during-status' and node == 3: clock[0] = 200*10**9
                    return row
                def until(action,predicate,code,seconds):
                    events.append(code)
                    if code in ('S06_WINDOW_CONSENSUS_READY','S06_HANDOVER_READY'):
                        self.assertLessEqual(seconds,20)
                    for _ in range(3):
                        value = action()
                        if predicate(value): return value
                    raise RuntimeError(code)
                journey.fee_control,journey.until = control,until
                journey.height = lambda:76
                journey.history = lambda through:events.append(('history',through))
                journey.fee_ready = lambda:events.append('handover')
                journey.fee_record = lambda label,value:failures.append((label,value))
                expected = {'history-race':'S06_WINDOW_STILL_CURRENT','final-race':'S06_WINDOW_STILL_CURRENT',
                    'persistent-false':'S06_WINDOW_CONSENSUS_READY',
                    'expired-before-work':'S06_ORIGINAL_READY_PARENT_EXPIRED',
                    'expires-during-status':'S06_ORIGINAL_READY_PARENT_EXPIRED'}.get(case)
                with mock.patch.object(driver.time,'monotonic_ns',side_effect=lambda:clock[0]):
                    if expected:
                        with self.assertRaisesRegex(RuntimeError,expected): journey.financial_ready(200)
                    else: journey.financial_ready(200)
                self.assertEqual((journey.capture.deadline_ns,journey.recovery_deadline_ns),(300*10**9,250*10**9))
                if case in ('success','history-race','final-race','before-transient','persistent-false','after-transient'):
                    self.assertLess(events.index(('history',76)),events.index('S06_NEW_COMMON_AUTHORITY_WINDOW'))
                    self.assertIn(('history',82),events)
                self.assertEqual(events.count('handover'),int(case in ('success','final-race','before-transient','after-transient')))
                self.assertEqual(len(failures),int(expected is not None))
                if case == 'history-race':
                    self.assertEqual(failures[0][1]['window'],tag(82))
                    self.assertEqual(failures[0][1]['before_handover_statuses'][0]['effective_authority_hex'],tag(87))
                if case == 'persistent-false':
                    self.assertFalse(failures[0][1]['before_handover_statuses'][0]['consensus_ready'])
                    self.assertEqual(events.count('S06_WINDOW_CONSENSUS_READY'),1)
                if case == 'expired-before-work': self.assertEqual(calls[0],0)

    def withdrawal(self,delivered=True,substituted=False):
        journey = driver.Journey.__new__(driver.Journey)
        journey.plan = driver.default_plan()
        journey.capture = SimpleNamespace(deadline_ns=time.monotonic_ns()+60*10**9)
        calls = []
        amount = int(journey.plan['external_atoms'])
        def external(label,owner,trade,operation):
            calls.append(copy.deepcopy(operation))
            driver.save(driver.ROOT/'results'/f'{label}.json',dict(operation=operation))
            if operation['operation'] == 'prepare': return dict(attempt_id_hex='01'*32)
            if operation['operation'] == 'sign': return dict(transaction_id_hex='02'*32)
            if operation['operation'] == 'query':
                return dict(attempt_ids_hex=['01'*32],canonical_charge=None if 'interruption' in label else dict(success=True))
            if operation['operation'] == 'continue_original':
                return dict(transaction_id_hex=('03' if substituted else '02')*32)
            if operation['operation'] == 'verify_delivery':
                return dict(checked_delivery=dict(action='Withdraw',amount=amount,delivered=delivered,
                    credit_before=amount,credit_after=0,recipient_before=1000,recipient_after=1000+amount-10,gas_paid=10))
            self.fail('unexpected operation')
        journey.external = external
        return journey,calls

    def test_reopened_withdrawal_uses_original_only(self):
        journey,calls = self.withdrawal()
        journey.transact('withdraw',2,'04'*32,'Withdraw',interrupt=True)
        self.assertEqual([c['operation'] for c in calls],
            ['prepare','sign','query','continue_original','query','verify_delivery'])
        self.assertEqual({c['attempt_id_hex'] for c in calls if 'attempt_id_hex' in c},{'01'*32})
        record = driver.read(driver.ROOT/'withdrawal-interruption.json')
        self.assertFalse(record['replacement_created'])

    def test_credit_cannot_be_reported_as_paid_withdrawal(self):
        journey,_ = self.withdrawal(delivered=False)
        with self.assertRaisesRegex(RuntimeError,'CREDIT_AND_DELIVERY_ARE_DISTINCT'):
            journey.transact('withdraw',2,'04'*32,'Withdraw',interrupt=True)
        self.assertFalse((driver.ROOT/'results/external-terminal-withdraw.json').exists())

    def test_changed_transaction_refuses_before_delivery(self):
        journey,calls = self.withdrawal(substituted=True)
        with self.assertRaisesRegex(RuntimeError,'ORIGINAL_SIGNED_TRANSACTION'):
            journey.transact('withdraw',2,'04'*32,'Withdraw',interrupt=True)
        self.assertNotIn('verify_delivery',[c['operation'] for c in calls])


if __name__ == '__main__': unittest.main()
