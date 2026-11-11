#!/usr/bin/env python3
"""Fixed protected RELEASE clock, candidate and headroom regressions."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('s08_release_controller', Path(__file__).with_name('swaps-s08.py'))
journey = importlib.util.module_from_spec(spec)
spec.loader.exec_module(journey)


class ProtectedReleaseTests(unittest.TestCase):
    def scaffold(self, root):
        def save(name, value):
            path = root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(journey.base.encoded(value))
        for name in set(journey.PROTECTED_RELEASE_LINEAGE.values()):
            save(name, dict(retained=name))
        quotes = dict(user_authorization_quote='I authorize a new allowance',
                      completion_quote='And I authorize whatever you need to complete the task',
                      authorization_context_question='The actual continuing completion authority question')
        save(journey.PROTECTED_READINESS_DECISION, quotes)
        roles = {name: dict(path='/objects/'+name,sha256_hex=name) for name in journey.WORKERS|{'helper','wallet','supplemental_verifier'}}
        roles['verifier'] = dict(path='/objects/primary',sha256_hex=journey.C1_PRIMARY_SHA)
        context = dict(schema='cec-swaps-s08-c2r-context-v1',root=str(root),restored_owner=str(root/'restored/bob'),
                       scope=journey.PROTECTED_SCOPE,protected_claim=True,readiness_correction=True,
                       expected=dict(command_id_hex=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE),
                       candidate_identity=dict(transaction_id_hex='11'*32,candidate_sha256='22'*32,proof_sha256='33'*32),
                       stopped=dict(native_records=280),stopped_state_file=journey.PROTECTED_READINESS_STOPPED,
                       remaining_forecast=dict(action_seconds=3400,cleanup_seconds=600),retained_files={})
        previous = dict(roles=roles,context=context)
        save(journey.PROTECTED_READINESS_SELECTION, previous)
        save(journey.RETAINED_COMPLETION_SELECTION,dict(expected_consumed_grant_digest_hex='44'*32))
        decision = dict(schema='cec-swaps-s08-protected-claim-release-owner-decision-v1',scope=journey.PROTECTED_SCOPE,mode=journey.PROTECTED_MODE,
                        release_successor=True,readiness_correction=False,explicit_owner_approval=True,authorization_basis='CONTINUING_COMPLETION_AUTHORITY',
                        new_independent_user_reply=False,financial_slot=4,existing_unit4_slot_only=True,new_proofs_authorized=0,new_financial_children_authorized=0,
                        budget_seconds=7200,action_seconds=6600,cleanup_reserve_seconds=600,expected_consumed_grant_digest_hex='44'*32,**quotes)
        decision.update({key:journey.sha(root/name) for key,name in journey.PROTECTED_RELEASE_LINEAGE.items()})
        save(journey.PROTECTED_RELEASE_DECISION,decision)
        files = {name:journey.sha(root/name) for name in (*journey.PROTECTED_RELEASE_LINEAGE.values(),journey.PROTECTED_RELEASE_DECISION)}
        release_context = dict(context,readiness_correction=False,release_successor=True,stopped=dict(native_records=292),
                               stopped_state_file=journey.PROTECTED_RELEASE_STOPPED,retained_files=files,
                               remaining_forecast=dict(action_seconds=5300,cleanup_seconds=600,service_startup_seconds=700,before_continue_action_seconds=4200))
        selected = dict(schema='cec-swaps-s08-protected-claim-selection-v1',root=str(root),scope=journey.PROTECTED_SCOPE,mode=journey.PROTECTED_MODE,
                        release_successor=True,readiness_correction=False,offline_complete=True,roles=copy.deepcopy(roles),supplemental_verifier=roles['supplemental_verifier'],
                        context=release_context,time_owner_decision_sha256=journey.sha(root/journey.PROTECTED_RELEASE_DECISION),
                        **{key:decision[key] for key in journey.PROTECTED_RELEASE_JOINS if key!='time_owner_decision_sha256'})
        selected['roles']['wallet_test'] = dict(path='/objects/release-sdk',sha256_hex='release-sdk')
        save(journey.PROTECTED_RELEASE_SELECTION,selected)
        return save,previous,selected

    def guarded_selection(self, previous):
        original = journey.protected_claim_selection
        def select(value=None, check_retained=True, readiness=False, release=False, execution=False,handover=False):
            if readiness and not release:
                return previous
            return original(value,check_retained,readiness,release,execution,handover)
        return mock.patch.object(journey,'protected_claim_selection',side_effect=select)

    def test_release_clock_preserves_predecessor_and_requires_explicit_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            save,previous,selected = self.scaffold(root)
            names = (journey.PROTECTED_READINESS_SELECTION,journey.PROTECTED_READINESS_CLOCK,journey.PREVIOUS_READINESS_PIN,journey.PREVIOUS_READINESS_USED)
            before = {name:(root/name).read_bytes() for name in names}
            with mock.patch.object(journey,'ROOT',root),self.guarded_selection(previous),mock.patch.object(journey,'protected_claim_stopped',return_value=selected['context']['stopped']):
                with self.assertRaisesRegex(RuntimeError,'RELEASE_EXPLICIT_ACTION'):
                    journey.Journey(unit4_completion=True,postproof=True,protected=True)
                journey.protected_claim_selection(selected,release=True)
                marker = journey.start_protected_claim(selected)
                self.assertTrue(marker['release_successor'])
                self.assertFalse(marker['readiness_correction'])
                self.assertEqual(marker['previous_protected_clock_sha256'],journey.sha(root/journey.PROTECTED_READINESS_CLOCK))
                self.assertEqual(marker['action_deadline_monotonic_ns']-marker['started_monotonic_ns'],6600*10**9)
                self.assertEqual(marker['deadline_monotonic_ns']-marker['action_deadline_monotonic_ns'],600*10**9)
                self.assertEqual(journey.selected_service_parent(),marker)
                with self.assertRaises(RuntimeError):journey.start_protected_claim(selected)
                with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(dict(marker,release_successor=False))
                with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(marker,now=marker['action_deadline_monotonic_ns'])
                bad = copy.deepcopy(selected)
                bad['context']['candidate_identity']['proof_sha256'] = '99'*32
                with self.assertRaises(RuntimeError):journey.protected_claim_selection(bad,release=True)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)

    def test_release_env_and_query_cannot_fall_back_to_readiness(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            save,previous,selected = self.scaffold(root)
            with mock.patch.object(journey,'ROOT',root),self.guarded_selection(previous),mock.patch.object(journey,'protected_claim_stopped',return_value=selected['context']['stopped']):
                profile = dict(CEC_SWAPS_S08_PROTECTED_CLAIM_SELECTION=str(root/journey.PROTECTED_RELEASE_SELECTION),CEC_SWAPS_S08_PHASE='validate-profile')
                journey.require_protected_claim_env(profile,profile=True)
                marker = journey.start_protected_claim(selected)
                env = dict(profile,CEC_SWAPS_S08_PHASE='protected-claim-continue',CEC_SWAPS_S08_TRADE=journey.C1_TRADE,
                           CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK=str(root/journey.PROTECTED_RELEASE_CLOCK),CEC_NAM_PHASE_DEADLINE_NS=str(marker['action_deadline_monotonic_ns']))
                journey.require_protected_claim_env(env)
                with self.assertRaises(RuntimeError):journey.require_protected_claim_env(dict(env,CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK=str(root/journey.PROTECTED_READINESS_CLOCK)))
                query = dict(schema='cec-swaps-s08-protected-claim-query-v1',status='PASS',release_successor=True,readiness_correction=False,
                             source_bound=True,signed_stage_verified=True,initial_protection=True,protected_time_installed=True,retained_time_installed=True,
                             financial_command_issued=False,owner_actor_started=False,proof_jobs_started=0,network_jobs_started=0,
                             selection_sha256=journey.sha(root/journey.PROTECTED_RELEASE_SELECTION),supplement_sha256=journey.sha(root/journey.PROTECTED_RELEASE_CLOCK),
                             time_owner_decision_sha256=selected['time_owner_decision_sha256'],consumed_grant_digest_hex=selected['expected_consumed_grant_digest_hex'],
                             original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,**selected['context']['candidate_identity'])
                save(journey.PROTECTED_RELEASE_QUERY,query)
                journey.load_protected_claim_query(0,selected)
                save(journey.PROTECTED_RELEASE_QUERY,dict(query,readiness_correction=True))
                with self.assertRaises(RuntimeError):journey.load_protected_claim_query(0,selected)

    def test_forecast_excludes_completed_query_only_at_the_late_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            save,previous,selected = self.scaffold(root)
            clock = dict(action_deadline_monotonic_ns=10**15)
            save(journey.PROTECTED_RELEASE_CLOCK,clock)
            save('clock-origin.json',dict(unix_seconds=0))
            save('limits.json',dict(funded_seconds=10**12))
            actor = object.__new__(journey.Journey)
            actor.protected_claim = actor.postproof = selected
            actor.total_deadline_ns = clock['action_deadline_monotonic_ns']+600*10**9
            actor.height = lambda:3000
            self.assertEqual(selected['context']['remaining_forecast']['before_continue_action_seconds'],4200)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'validate_protected_claim_clock',return_value=(actor.total_deadline_ns,clock['action_deadline_monotonic_ns'])):
                for startup,remaining,accepted in ((True,6001,True),(True,6000,False),(False,5301,True),(False,5300,False)):
                    with self.subTest(startup=startup,remaining=remaining),mock.patch.object(journey.time,'monotonic_ns',return_value=clock['action_deadline_monotonic_ns']-remaining*10**9):
                        if accepted:actor.require_postproof_headroom(startup=startup)
                        else:
                            with self.assertRaises(RuntimeError):actor.require_postproof_headroom(startup=startup)


    def test_startup_execution_gets_a_new_clock_but_keeps_the_unused_release_and_readiness_lineage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            save,previous,release = self.scaffold(root)
            save(journey.PROTECTED_RELEASE_CLOCK,dict(historical='expired unused RELEASE clock'))
            save(journey.PROTECTED_RELEASE_EXECUTION_STOPPED,dict(native_records=296))
            save(journey.PROTECTED_RELEASE_EXECUTION_COMPARISON,dict(status='PASS',existing_full_replay_reused=True))
            decision = dict(journey.read(root/journey.PROTECTED_RELEASE_DECISION),
                schema='cec-swaps-s08-protected-claim-release-execution-owner-decision-v1',release_execution_successor=True)
            decision.update({key:journey.sha(root/name) for key,name in journey.PROTECTED_RELEASE_EXECUTION_LINEAGE.items()})
            save(journey.PROTECTED_RELEASE_EXECUTION_DECISION,decision)
            files = dict(release['context']['retained_files'])
            for name in (*journey.PROTECTED_RELEASE_EXECUTION_LINEAGE.values(),journey.PROTECTED_RELEASE_EXECUTION_DECISION):
                files[name] = journey.sha(root/name)
            selected = dict(release,release_execution_successor=True,
                time_owner_decision_sha256=journey.sha(root/journey.PROTECTED_RELEASE_EXECUTION_DECISION),
                **{key:decision[key] for key in journey.PROTECTED_RELEASE_EXECUTION_JOINS if key!='time_owner_decision_sha256'})
            selected['roles'] = dict(release['roles'],wallet_test=dict(path='/objects/execution-sdk',sha256_hex='execution-sdk'))
            selected['context'] = dict(release['context'],release_execution_successor=True,stopped=dict(native_records=296),
                stopped_state_file=journey.PROTECTED_RELEASE_EXECUTION_STOPPED,retained_files=files,
                remaining_forecast=dict(release['context']['remaining_forecast'],service_startup_seconds=850,preopen_seconds=600))
            save(journey.PROTECTED_RELEASE_EXECUTION_SELECTION,selected)
            before = {name:(root/name).read_bytes() for name in (journey.PROTECTED_RELEASE_SELECTION,journey.PROTECTED_RELEASE_CLOCK,
                journey.PROTECTED_RELEASE_DECISION,journey.PROTECTED_READINESS_CLOCK,journey.PREVIOUS_READINESS_USED)}
            with mock.patch.object(journey,'ROOT',root),self.guarded_selection(previous),mock.patch.object(journey,'protected_claim_stopped',return_value=selected['context']['stopped']):
                journey.protected_claim_selection(selected,release=True,execution=True)
                with self.assertRaisesRegex(RuntimeError,'RELEASE_EXECUTION_EXPLICIT_ACTION'):
                    journey.Journey(unit4_completion=True,postproof=True,protected=True,release=True)
                marker = journey.start_protected_claim(selected)
                self.assertTrue(marker['release_execution_successor'])
                self.assertTrue(marker['release_successor'])
                self.assertFalse(marker['readiness_correction'])
                self.assertEqual(marker['previous_release_clock_sha256'],journey.sha(root/journey.PROTECTED_RELEASE_CLOCK))
                self.assertEqual(marker['previous_protected_clock_sha256'],journey.sha(root/journey.PROTECTED_READINESS_CLOCK))
                self.assertEqual(marker['action_deadline_monotonic_ns']-marker['started_monotonic_ns'],6600*10**9)
                self.assertEqual(journey.selected_service_parent(),marker)
                with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(dict(marker,release_execution_successor=False))
                with self.assertRaises(RuntimeError):journey.start_protected_claim(selected)
                self.assertFalse((root/journey.PROTECTED_RELEASE_QUERY).exists())
                self.assertFalse((root/'restored/bob/swap-s08-protected-claim-release.used').exists())
                actor = object.__new__(journey.Journey)
                actor.protected_claim = actor.postproof = selected
                actor.total_deadline_ns = marker['deadline_monotonic_ns']
                with mock.patch.object(journey,'validate_protected_claim_clock',return_value=(actor.total_deadline_ns,marker['action_deadline_monotonic_ns'])):
                    for remaining,accepted in ((6151,True),(6150,False)):
                        with mock.patch.object(journey.time,'monotonic_ns',return_value=marker['action_deadline_monotonic_ns']-remaining*10**9):
                            if accepted:actor.require_postproof_headroom(startup=True)
                            else:
                                with self.assertRaises(RuntimeError):actor.require_postproof_headroom(startup=True)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)


    def test_handover_forecast_prices_one_successful_write_without_optimization_credit(self):
        trace = b''
        for attempt,(guard,handoff,write) in enumerate(((46788,70097,38987),(39296,108156,39339),(39712,103848,39365)),1):
            trace += (f'API_LOCAL_GUARDED_HTTP stage=NATIVE_READY_HANDOFF begin initial_guard_elapsed_ms={guard}\n'
                      f'API_LOCAL_GUARDED_HTTP stage=NATIVE_READY_HANDOFF returned elapsed_ms={handoff}\n'
                      f'API_LOCAL_GUARDED_HTTP stage=POST_READY_WRITE_AUTH returned auth_elapsed_ms={write} ready_to_write_ms={write} authorized=true\n'
                      f'PNDR_SUBMIT stage=NATIVE_RESPONSE attempt={attempt} api_code=20\n').encode()
        forecast = journey.protected_handover_forecast(4263.463,1162.603,141.237,trace)
        self.assertEqual(forecast['measured_extra_failed_rechecks_seconds'],369.716)
        self.assertAlmostEqual(forecast['modeled_first_success_with_post_claim_seconds'],5054.527)
        self.assertAlmostEqual(forecast['modeled_after_query_first_success_with_post_claim_seconds'],3750.687)
        self.assertEqual((forecast['action_seconds'],forecast['before_continue_action_seconds'],forecast['service_startup_seconds'],forecast['preopen_seconds']),(5300,4200,1150,850))
        self.assertEqual(forecast['optimization_savings_credited_seconds'],0)
        self.assertTrue(forecast['absolute_clock_bounds_retries'])
        self.assertEqual(forecast['estimate_basis'],'FIRST_SUCCESSFUL_WRITE_PATH_NOT_UPPER_BOUND')
        with self.assertRaises(RuntimeError):journey.protected_handover_forecast(4263.463,1162.603,141.237,trace.replace(b'attempt=2 api_code=20',b'attempt=2 api_code=0'))
        with self.assertRaises(RuntimeError):journey.protected_handover_forecast(4900,1162.603,141.237,trace)

    def test_handover_clock_links_consumed_release_without_resetting_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            save,previous,release = self.scaffold(root)
            executed = dict(release,release_execution_successor=True)
            executed['context'] = dict(release['context'],release_execution_successor=True,stopped=dict(native_records=296))
            save(journey.PROTECTED_RELEASE_EXECUTION_SELECTION,executed)
            save(journey.PROTECTED_RELEASE_EXECUTION_CLOCK,dict(historical='expired installed and consumed RELEASE clock'))
            save(journey.PROTECTED_RELEASE_EXECUTION_DECISION,dict(journey.read(root/journey.PROTECTED_RELEASE_DECISION),release_execution_successor=True))
            save(journey.PROTECTED_RELEASE_QUERY,dict(installed=True))
            save(journey.PREVIOUS_RELEASE_PIN,dict(immutable='actual consumed release pin'))
            (root/journey.PREVIOUS_RELEASE_USED).write_bytes(journey.sha(root/journey.PREVIOUS_RELEASE_PIN).encode())
            save(journey.PROTECTED_HANDOVER_STOPPED,dict(native_records=304))
            save(journey.PROTECTED_HANDOVER_RECONCILIATION,dict(status='PASS'))
            decision = dict(journey.read(root/journey.PROTECTED_RELEASE_EXECUTION_DECISION),
                schema='cec-swaps-s08-protected-claim-handover-owner-decision-v1',handover_successor=True,
                release_successor=False,release_execution_successor=False,readiness_correction=False)
            decision.update({key:journey.sha(root/name) for key,name in journey.PROTECTED_HANDOVER_LINEAGE.items()})
            save(journey.PROTECTED_HANDOVER_DECISION,decision)
            files = dict(executed['context']['retained_files'])
            for name in (*journey.PROTECTED_HANDOVER_LINEAGE.values(),journey.PROTECTED_HANDOVER_DECISION):files[name]=journey.sha(root/name)
            selected = dict(executed,handover_successor=True,release_successor=False,release_execution_successor=False,readiness_correction=False,
                time_owner_decision_sha256=journey.sha(root/journey.PROTECTED_HANDOVER_DECISION),
                **{key:decision[key] for key in journey.PROTECTED_HANDOVER_JOINS if key!='time_owner_decision_sha256'})
            selected['roles'] = dict(executed['roles'],wallet_test=dict(path='/objects/handover-sdk',sha256_hex='handover-sdk'))
            selected['context'] = dict(executed['context'],handover_successor=True,release_successor=False,release_execution_successor=False,
                stopped=dict(native_records=304),stopped_state_file=journey.PROTECTED_HANDOVER_STOPPED,retained_files=files,
                remaining_forecast=dict(executed['context']['remaining_forecast'],service_startup_seconds=1150,preopen_seconds=850))
            save(journey.PROTECTED_HANDOVER_SELECTION,selected)
            before = {name:(root/name).read_bytes() for name in journey.PROTECTED_HANDOVER_LINEAGE.values()}
            original = journey.protected_claim_selection
            def select(value=None,check_retained=True,readiness=False,release=False,execution=False,handover=False):
                if execution:return executed
                return original(value,check_retained,readiness,release,execution,handover)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'protected_claim_selection',side_effect=select),mock.patch.object(journey,'protected_claim_stopped',return_value=selected['context']['stopped']):
                journey.protected_claim_selection(selected,handover=True)
                with self.assertRaisesRegex(RuntimeError,'HANDOVER_EXPLICIT_ACTION'):journey.Journey(unit4_completion=True,postproof=True,protected=True,release=True,release_execution=True)
                bad = copy.deepcopy(selected);bad['context']['candidate_identity']['proof_sha256']='99'*32
                with self.assertRaises(RuntimeError):journey.protected_claim_selection(bad,handover=True)
                clock = journey.start_protected_claim(selected)
                self.assertTrue(clock['handover_successor'])
                self.assertFalse(clock['release_successor'])
                self.assertFalse(clock['release_execution_successor'])
                self.assertEqual(clock['previous_release_clock_sha256'],journey.sha(root/journey.PROTECTED_RELEASE_EXECUTION_CLOCK))
                self.assertEqual(clock['previous_release_used_sha256'],journey.sha(root/journey.PREVIOUS_RELEASE_USED))
                self.assertEqual(journey.selected_service_parent(),clock)
                env = dict(CEC_SWAPS_S08_PROTECTED_CLAIM_SELECTION=str(root/journey.PROTECTED_HANDOVER_SELECTION),
                    CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK=str(root/journey.PROTECTED_HANDOVER_CLOCK),
                    CEC_SWAPS_S08_PHASE='protected-claim-continue',CEC_SWAPS_S08_TRADE=journey.C1_TRADE,
                    CEC_NAM_PHASE_DEADLINE_NS=str(clock['action_deadline_monotonic_ns']))
                journey.require_protected_claim_env(env)
                with self.assertRaises(RuntimeError):journey.require_protected_claim_env(dict(env,CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK=str(root/journey.PROTECTED_RELEASE_EXECUTION_CLOCK)))
                with self.assertRaises(RuntimeError):journey.start_protected_claim(selected)
                with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(dict(clock,previous_release_clock_sha256='00'*32))
                actor = object.__new__(journey.Journey);actor.protected_claim=actor.postproof=selected
                actor.total_deadline_ns=clock['deadline_monotonic_ns']
                with mock.patch.object(journey,'validate_protected_claim_clock',return_value=(actor.total_deadline_ns,clock['action_deadline_monotonic_ns'])):
                    for remaining,accepted in ((6451,True),(6450,False)):
                        with mock.patch.object(journey.time,'monotonic_ns',return_value=clock['action_deadline_monotonic_ns']-remaining*10**9):
                            if accepted:actor.require_postproof_headroom(startup=True)
                            else:
                                with self.assertRaises(RuntimeError):actor.require_postproof_headroom(startup=True)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)
            self.assertFalse((root/journey.PROTECTED_HANDOVER_QUERY).exists())
            self.assertFalse((root/'restored/bob/swap-s08-protected-claim-handover.used').exists())


if __name__ == '__main__':
    unittest.main()
