#!/usr/bin/env python3
"""Fixed protected RELEASE clock, candidate and headroom regressions."""
import copy
import importlib.util
import json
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
        def select(value=None, check_retained=True, readiness=False, release=False, execution=False,handover=False,handover_time=False,handover_time_startup=False):
            if readiness and not release:
                return previous
            return original(value,check_retained,readiness,release,execution,handover,handover_time,handover_time_startup)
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
                with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(dict(marker,budget_seconds=9000,action_deadline_monotonic_ns=marker['action_deadline_monotonic_ns']+1800*10**9,deadline_monotonic_ns=marker['deadline_monotonic_ns']+1800*10**9,action_deadline_unix=marker['action_deadline_unix']+1800,deadline_unix=marker['deadline_unix']+1800))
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
            def select(value=None,check_retained=True,readiness=False,release=False,execution=False,handover=False,handover_time=False,handover_time_startup=False):
                if execution:return executed
                return original(value,check_retained,readiness,release,execution,handover,handover_time,handover_time_startup)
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


    def test_unused_time_amendment_forecast_prices_all_latest_stages(self):
        previous = dict(estimate_basis='FIRST_SUCCESSFUL_WRITE_PATH_NOT_UPPER_BOUND',optimization_savings_credited_seconds=0,
            modeled_after_query_first_success_with_post_claim_seconds=3750.686889)
        forecast = journey.protected_handover_time_forecast(previous,1016.376247,1386.870831,193.434649)
        self.assertAlmostEqual(forecast['modeled_first_success_with_post_claim_seconds'],6174.832369)
        self.assertEqual((forecast['action_seconds'],forecast['before_continue_action_seconds'],forecast['service_startup_seconds'],forecast['preopen_max_seconds'],forecast['post_node_startup_reserve_seconds']),(6300,4700,1300,1800,300))
        self.assertAlmostEqual(forecast['audit_history_replay_margin_seconds'],125.167631)
        self.assertAlmostEqual(forecast['after_query_margin_seconds'],105.473111)
        self.assertEqual(forecast['named_remaining_reserves'],dict(recovered_dual_audit_seconds=300,history_reserve_seconds=120,signed_replay_seconds=300,contingency_seconds=123.84))
        self.assertEqual(forecast['finite_data_optimization_credit_seconds'],0)
        self.assertGreater(forecast['action_seconds']+forecast['service_startup_seconds'],6600)
        self.assertLess(forecast['measured_query_seconds']+forecast['measured_actor_open_seconds']+forecast['before_continue_action_seconds'],forecast['action_seconds'])
        with self.assertRaises(RuntimeError):journey.protected_handover_time_forecast(previous,1300,1386.870831,193.434649)
        with self.assertRaises(RuntimeError):journey.protected_handover_time_forecast(previous,1016.376247,1500,193.434649)

    def test_unused_handover_time_amendment_preserves_original_pin_and_sole_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            save,_,release = self.scaffold(root)
            for name in set(journey.PROTECTED_HANDOVER_TIME_LINEAGE.values()):
                if not (root/name).exists():save(name,dict(retained=name))
            save(journey.PROTECTED_HANDOVER_DECISION,journey.read(root/journey.PROTECTED_RELEASE_DECISION))
            save(journey.PROTECTED_HANDOVER_CLOCK,dict(expired='old clock is lineage DATA'))
            previous = dict(release,handover_successor=True,release_successor=False,release_execution_successor=False)
            previous['context'] = dict(release['context'],handover_successor=True,release_successor=False,release_execution_successor=False,
                stopped=dict(native_records=304),stopped_state_file=journey.PROTECTED_HANDOVER_STOPPED)
            save(journey.PROTECTED_HANDOVER_SELECTION,previous)
            decision = dict(journey.read(root/journey.PROTECTED_HANDOVER_DECISION),
                schema='cec-swaps-s08-protected-claim-handover-time-owner-decision-v1',handover_successor=True,
                handover_time_amendment=True,release_successor=False,release_execution_successor=False,readiness_correction=False,
                explicit_allowance_approval=True,new_independent_user_reply=True,allowance_approval_quote='Yes',
                allowance_approval_question='Approve one9000total/8400action/600cleanup time allowance?',budget_seconds=9000,action_seconds=8400)
            decision.update({key:journey.sha(root/name) for key,name in journey.PROTECTED_HANDOVER_TIME_LINEAGE.items()})
            save(journey.PROTECTED_HANDOVER_TIME_DECISION,decision)
            files = dict(previous['context']['retained_files'])
            for name in (*journey.PROTECTED_HANDOVER_TIME_LINEAGE.values(),journey.PROTECTED_HANDOVER_TIME_DECISION):files[name]=journey.sha(root/name)
            selected = dict(previous,handover_time_amendment=True,
                time_owner_decision_sha256=journey.sha(root/journey.PROTECTED_HANDOVER_TIME_DECISION),
                **{key:decision[key] for key in journey.PROTECTED_HANDOVER_TIME_JOINS if key!='time_owner_decision_sha256'})
            selected['roles'] = dict(previous['roles'],wallet_test=dict(path='/objects/time-sdk',sha256_hex='time-sdk'))
            selected['context'] = dict(previous['context'],handover_time_amendment=True,stopped=dict(native_records=312),
                stopped_state_file=journey.PROTECTED_HANDOVER_TIME_STOPPED,retained_files=files,
                remaining_forecast=dict(action_seconds=6300,cleanup_seconds=600,service_startup_seconds=1300,preopen_max_seconds=1800,post_node_startup_reserve_seconds=300,before_continue_action_seconds=4700))
            save(journey.PROTECTED_HANDOVER_TIME_SELECTION,selected)
            before = {name:(root/name).read_bytes() for name in journey.PROTECTED_HANDOVER_TIME_LINEAGE.values()}
            original = journey.protected_claim_selection
            def select(value=None,check_retained=True,readiness=False,release=False,execution=False,handover=False,handover_time=False,handover_time_startup=False):
                if handover and not handover_time:return previous
                return original(value,check_retained,readiness,release,execution,handover,handover_time,handover_time_startup)
            with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'protected_claim_selection',side_effect=select),mock.patch.object(journey,'protected_claim_stopped',return_value=selected['context']['stopped']):
                journey.protected_claim_selection(selected,handover=True,handover_time=True)
                with self.assertRaisesRegex(RuntimeError,'HANDOVER_TIME_EXPLICIT_ACTION'):journey.Journey(unit4_completion=True,postproof=True,protected=True,handover=True)
                save(journey.PROTECTED_HANDOVER_TIME_DECISION,dict(decision,new_independent_user_reply=False))
                with self.assertRaises(RuntimeError):journey.protected_claim_decision(handover=True,handover_time=True)
                save(journey.PROTECTED_HANDOVER_TIME_DECISION,dict(decision,allowance_approval_quote=''))
                with self.assertRaises(RuntimeError):journey.protected_claim_decision(handover=True,handover_time=True)
                save(journey.PROTECTED_HANDOVER_TIME_DECISION,decision)
                clock=journey.start_protected_claim(selected)
                self.assertEqual(clock['budget_seconds'],9000)
                self.assertEqual(clock['action_deadline_monotonic_ns']-clock['started_monotonic_ns'],8400*10**9)
                self.assertEqual(clock['deadline_monotonic_ns']-clock['started_monotonic_ns'],9000*10**9)
                self.assertTrue(clock['handover_time_amendment'])
                self.assertTrue(clock['handover_successor'])
                for field in journey.PROTECTED_HANDOVER_TIME_JOINS:self.assertEqual(clock[field],selected[field])
                self.assertEqual(journey.selected_service_parent(),clock)
                self.assertEqual(clock['deadline_monotonic_ns']-clock['action_deadline_monotonic_ns'],600*10**9)
                with self.assertRaises(RuntimeError):journey.start_protected_claim(selected)
                with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(dict(clock,previous_handover_pin_sha256='00'*32))
                bad=copy.deepcopy(selected);bad['context']['candidate_identity']['proof_sha256']='ff'*32
                with self.assertRaises(RuntimeError):journey.protected_claim_selection(bad,handover=True,handover_time=True)
                env=dict(CEC_SWAPS_S08_PROTECTED_CLAIM_SELECTION=str(root/journey.PROTECTED_HANDOVER_TIME_SELECTION),
                    CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK=str(root/journey.PROTECTED_HANDOVER_TIME_CLOCK),CEC_SWAPS_S08_PHASE='protected-claim-continue',
                    CEC_SWAPS_S08_TRADE=journey.C1_TRADE,CEC_NAM_PHASE_DEADLINE_NS=str(clock['action_deadline_monotonic_ns']))
                journey.require_protected_claim_env(env)
                with self.assertRaises(RuntimeError):journey.require_protected_claim_env(dict(env,CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK=str(root/journey.PROTECTED_HANDOVER_CLOCK)))
                actor=object.__new__(journey.Journey);actor.protected_claim=actor.postproof=selected;actor.total_deadline_ns=clock['deadline_monotonic_ns']
                with mock.patch.object(journey,'validate_protected_claim_clock',return_value=(actor.total_deadline_ns,clock['action_deadline_monotonic_ns'])):
                    for remaining,accepted in ((7601,True),(7600,False)):
                        with mock.patch.object(journey.time,'monotonic_ns',return_value=clock['action_deadline_monotonic_ns']-remaining*10**9):
                            if accepted:actor.require_postproof_headroom(startup=True)
                            else:
                                with self.assertRaises(RuntimeError):actor.require_postproof_headroom(startup=True)
                original_time={name:(root/name).read_bytes() for name in (journey.PROTECTED_HANDOVER_TIME_SELECTION,journey.PROTECTED_HANDOVER_TIME_CLOCK,journey.PROTECTED_HANDOVER_TIME_DECISION)}
                save(journey.PROTECTED_HANDOVER_TIME_STARTUP_STOPPED,dict(native_records=316))
                startup_decision=dict(decision,schema='cec-swaps-s08-protected-claim-handover-time-startup-owner-decision-v1',
                    handover_time_startup_execution=True,new_independent_user_reply=False,continuation_authorization_quote=decision['allowance_approval_quote'])
                startup_decision.update({key:journey.sha(root/name) for key,name in journey.PROTECTED_HANDOVER_TIME_STARTUP_LINEAGE.items()})
                save(journey.PROTECTED_HANDOVER_TIME_STARTUP_DECISION,startup_decision)
                startup_files=dict(files)
                for name in (*journey.PROTECTED_HANDOVER_TIME_STARTUP_LINEAGE.values(),journey.PROTECTED_HANDOVER_TIME_STARTUP_DECISION):startup_files[name]=journey.sha(root/name)
                startup=dict(selected,handover_time_startup_execution=True,
                    time_owner_decision_sha256=journey.sha(root/journey.PROTECTED_HANDOVER_TIME_STARTUP_DECISION),
                    **{key:startup_decision[key] for key in journey.PROTECTED_HANDOVER_TIME_STARTUP_JOINS if key!='time_owner_decision_sha256'})
                startup['roles']=dict(selected['roles'],wallet_test=dict(path='/objects/startup-sdk',sha256_hex='startup-sdk'))
                startup['context']=dict(selected['context'],handover_time_startup_execution=True,stopped=dict(native_records=316),
                    stopped_state_file=journey.PROTECTED_HANDOVER_TIME_STARTUP_STOPPED,retained_files=startup_files)
                save(journey.PROTECTED_HANDOVER_TIME_STARTUP_SELECTION,startup)
                with mock.patch.object(journey,'protected_claim_stopped',return_value=startup['context']['stopped']):
                    journey.protected_claim_selection(startup,handover=True,handover_time=True,handover_time_startup=True)
                    with self.assertRaisesRegex(RuntimeError,'TIME_STARTUP_EXPLICIT_ACTION'):journey.Journey(unit4_completion=True,postproof=True,protected=True,handover=True,handover_time=True)
                    save(journey.PROTECTED_HANDOVER_TIME_STARTUP_DECISION,dict(startup_decision,new_independent_user_reply=True))
                    with self.assertRaises(RuntimeError):journey.protected_claim_decision(handover=True,handover_time=True,handover_time_startup=True)
                    save(journey.PROTECTED_HANDOVER_TIME_STARTUP_DECISION,dict(startup_decision,continuation_authorization_quote='different quote'))
                    with self.assertRaises(RuntimeError):journey.protected_claim_decision(handover=True,handover_time=True,handover_time_startup=True)
                    save(journey.PROTECTED_HANDOVER_TIME_STARTUP_DECISION,startup_decision)
                    startup_clock=journey.start_protected_claim(startup)
                    self.assertTrue(startup_clock['handover_time_startup_execution'])
                    self.assertEqual(startup_clock['previous_time_clock_sha256'],journey.sha(root/journey.PROTECTED_HANDOVER_TIME_CLOCK))
                    self.assertEqual(startup_clock['budget_seconds'],9000)
                    self.assertEqual(journey.selected_service_parent(),startup_clock)
                    with self.assertRaises(RuntimeError):journey.start_protected_claim(startup)
                    with self.assertRaises(RuntimeError):journey.validate_protected_claim_clock(dict(startup_clock,previous_time_selection_sha256='00'*32))
                for name,raw in original_time.items():self.assertEqual((root/name).read_bytes(),raw)
            for name,raw in before.items():self.assertEqual((root/name).read_bytes(),raw)
            self.assertFalse((root/journey.PREVIOUS_HANDOVER_USED).exists())
            self.assertFalse((root/journey.PROTECTED_HANDOVER_TIME_QUERY).exists())
            self.assertFalse((root/journey.PROTECTED_HANDOVER_TIME_PIN).exists())


    def test_amendment_outer_clock_does_not_widen_the_inner_typed_grant(self):
        schema='cec-swaps-s08-protected-claim-clock-v1'
        self.assertEqual(journey.bounded_retained_clock_seconds(dict(handover_time_amendment=True),schema),(9000,8400))
        self.assertEqual(journey.bounded_retained_clock_seconds(dict(handover_time_amendment=True),'cec-swaps-s08-retained-completion-local-supplement-v1'),(7200,6600))
        self.assertEqual(journey.bounded_retained_clock_seconds({},schema),(7200,6600))
        clock=dict(boot_id='sameboot',started_monotonic_ns=1000*10**9,action_deadline_monotonic_ns=9400*10**9,start_unix=100,action_deadline_unix=8500)
        digest='11'*32
        grant=dict(boot_id='sameboot',supplement=list(bytes.fromhex(digest)),started_monotonic_ns=2200*10**9,
            action_deadline_monotonic_ns=8800*10**9,bounds=dict(start_unix=1300,deadline_unix=7900))
        journey.require_protected_inner_clock(grant,clock,digest)
        crossed=[]
        crossed.append(dict(grant,action_deadline_monotonic_ns=9400*10**9,bounds=dict(start_unix=1300,deadline_unix=8500)))
        crossed.append(dict(grant,started_monotonic_ns=999*10**9,bounds=dict(start_unix=99,deadline_unix=7900)))
        crossed.append(dict(grant,action_deadline_monotonic_ns=9401*10**9,bounds=dict(start_unix=1300,deadline_unix=8501)))
        crossed.append(dict(grant,boot_id='otherboot'))
        crossed.append(dict(grant,bounds=dict(start_unix=1303,deadline_unix=7903)))
        for value in crossed:
            with self.subTest(value=value),self.assertRaises(RuntimeError):journey.require_protected_inner_clock(value,clock,digest)
        with self.assertRaises(RuntimeError):journey.require_protected_inner_clock(grant,clock,'22'*32)


    def test_amendment_preopen_reserves_the_phase_and_post_node_startup(self):
        second=10**9
        self.assertEqual(journey.protected_handover_preopen_deadlines(10000*second,1000*second),(2800*second,3700*second))
        self.assertEqual(journey.protected_handover_preopen_deadlines(10000*second,2000*second),(3400*second,3700*second))
        self.assertEqual(journey.protected_handover_preopen_deadlines(10000*second,3399*second),(3400*second,3700*second))
        with self.assertRaises(RuntimeError):journey.protected_handover_preopen_deadlines(10000*second,3400*second)
        with self.assertRaises(RuntimeError):journey.protected_handover_preopen_deadlines(10000*second,3500*second)


    def test_skewed_cold_nodes_start_own_engines_then_adopt_exact_processes(self):
        lab=journey.module('s08_virtual_adoption_lab',journey.C/'scripts/cec-lab')
        for fail_last in (False,True):
            with self.subTest(fail_last=fail_last),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);native=root/'native';native.mkdir()
                (native/'processes.json').write_text('{}')
                (native/'cpu-envelope.json').write_text('{"selected_cpus":[0]}')
                stopped=dict(native_records=0,process_records_sha256=journey.sha(native/'processes.json'))
                now=[0.0];events=[]
                ready={'v000':210.0,'v001':1.0,'v002':350.0 if not fail_last else 10**6,'v003':121.0}
                class Run:
                    path=native;_context=None;_swaps_s08=True
                    manifest=dict(validators=[dict(operator_id=f'v{n:03}',abci_address=f'127.0.0.1:{32000+n}') for n in range(4)])
                    def __init__(self):self.records=[];self.engine_started={};self.stopped=[]
                    def __getattr__(self,name):
                        if name.startswith(('_dpos_','_nam_','_swaps_')):return False
                        raise AttributeError(name)
                    def lock(self):return journey.contextlib.nullcontext()
                    def require_reference_signing(self):events.append(('reference',now[0]))
                    def enforce_workload_envelope(self):pass
                    def native_preflight(self,operator):events.append(('preflight',operator['operator_id'],now[0]))
                    def _prepare_s28_node(self,records):pass
                    def _prepare_p7_node(self,records):pass
                    def processes(self):return self.records
                    def latest(self,records,operator,kind):return next((v for v in reversed(records) if v['operator']==operator and v['kind']==kind),None)
                    def check_process(self,row):
                        if row.get('terminal'):return False
                        return row['kind']!='node' or now[0]<=ready[row['operator']]+90 or row['operator'] in self.engine_started
                    def spawn(self,operator,kind,records):
                        name=operator['operator_id'];old=self.latest(records,name,kind)
                        if old is not None and self.check_process(old):return old
                        self.require_reference_signing()
                        if kind=='engine':
                            self.native_preflight(operator)
                            assert ready[name]<=now[0]<ready[name]+90
                            self.engine_started[name]=now[0]
                        row=dict(operator=name,kind=kind,pid=100+len(records),start_ticks=str(len(records)),boot_id='virtual')
                        records.append(row);events.append(('spawn',kind,name,now[0]));return row
                    def status(self):return dict(ready=len(self.engine_started)==4)
                    def terminate(self,row):row['terminal']='STOPPED';self.stopped.append(row['pid'])
                    def save_processes(self,records):pass
                    def stop(self):
                        for row in sorted(self.records,key=lambda r:r['kind']!='engine'):self.terminate(row)
                run=Run()
                def connect(address,timeout):
                    name=f'v{address[1]-32000:03}'
                    if now[0]<ready[name]:raise OSError('cold reopening')
                    return journey.contextlib.nullcontext()
                def sleep(seconds):now[0]+=seconds
                engines=[]
                with mock.patch.object(journey,'ROOT',root),mock.patch.object(journey,'protected_handover_time_selected',return_value=True),mock.patch.object(journey.time,'monotonic',side_effect=lambda:now[0]),mock.patch.object(journey.time,'monotonic_ns',side_effect=lambda:int(now[0]*10**9)),mock.patch.object(journey.time,'sleep',side_effect=sleep),mock.patch.object(journey.socket,'create_connection',side_effect=connect),mock.patch.object(lab,'envelope_process_tasks'):
                    if fail_last:
                        try:
                            with self.assertRaisesRegex(RuntimeError,'PREOPEN_DEADLINE'):
                                journey.preopen_protected_readiness_nodes(run,stopped,10000*10**9,preopen_deadline_ns=500*10**9,engine_records=engines)
                        finally:run.stop()
                        self.assertEqual(len(run.records),7)
                        self.assertEqual(set(run.stopped),{row['pid'] for row in run.records})
                        self.assertTrue(all(not run.check_process(row) for row in run.records))
                    else:
                        nodes=journey.preopen_protected_readiness_nodes(run,stopped,10000*10**9,preopen_deadline_ns=500*10**9,engine_records=engines)
                        self.assertGreater(max(ready.values())-min(ready.values()),90)
                        self.assertEqual([row['operator'] for row in engines],['v001','v003','v000','v002'])
                        self.assertTrue(all(0<=run.engine_started[name]-ready[name]<1 for name in ready))
                        original={(r['operator'],r['kind'],r['pid'],r['start_ticks']) for r in run.records}
                        self.assertTrue(lab.Run.start(run)['ready'])
                        self.assertEqual(original,{(r['operator'],r['kind'],r['pid'],r['start_ticks']) for r in run.records})
                        journey.require_protected_readiness_adoption(run,stopped,nodes,expected_engines=engines)
                        current=next(i for i,r in enumerate(run.records) if r['kind']=='engine')
                        run.records[current]=dict(run.records[current],pid=999)
                        with self.assertRaises(RuntimeError):journey.require_protected_readiness_adoption(run,stopped,nodes,expected_engines=engines)
                        run.stop()


    def test_descendant_unobserved_exit_requires_current_absence_and_preserves_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'native').mkdir()
            def save(name,value):
                (root/name).write_bytes(journey.base.encoded(value))
            cleanup=dict(scope='S08-C2R',cleanup_finished_monotonic_ns=1,native_stop_complete=True,
                cleanup_overrun_seconds=0,success=False,original_parent_deadline_ns=123,owned_children=[])
            save('cleanup-test.json',cleanup)
            save(journey.C2R_SUPPLEMENT,dict(deadline_monotonic_ns=123))
            save(journey.C2R_FINAL_STATE,dict(stopped=dict(native_records=152,cleanup_file='cleanup-test.json',
                cleanup_sha256=journey.sha(root/'cleanup-test.json'),closed_ports=[32000]),all_recorded_owned_pids_absent=[]))
            rows=[dict(pid=8000000+n,terminal='STOPPED_PIDFD_EXIT_OBSERVED') for n in range(152)]
            rows.append(dict(pid=8000152,terminal='NOT_RUNNING_EXIT_UNOBSERVED'))
            class Probe:
                def __enter__(self):return self
                def __exit__(self,*args):pass
                def settimeout(self,value):pass
                def connect_ex(self,address):return 111
            with mock.patch.object(journey.socket,'socket',return_value=Probe()):
                save('native/processes.json',dict(processes=rows))
                self.assertEqual(journey.c2r_stopped(root,initial=False)['native_records'],153)
                self.assertEqual(journey.read(root/'native/processes.json')['processes'][-1]['terminal'],'NOT_RUNNING_EXIT_UNOBSERVED')
                rows[-1]['pid']=journey.os.getpid();save('native/processes.json',dict(processes=rows))
                with self.assertRaisesRegex(RuntimeError,'CURRENT_PROCESS_SOCKET_OWNERSHIP'):journey.c2r_stopped(root,initial=False)
                rows[-1]['pid']=8000152;rows[0]['terminal']='NOT_RUNNING_EXIT_UNOBSERVED';save('native/processes.json',dict(processes=rows))
                with self.assertRaisesRegex(RuntimeError,'ACTUAL_STOPPED_INVENTORY'):journey.c2r_stopped(root,initial=False)


class CoreControlSocketTests(unittest.TestCase):
    def test_only_refused_stable_private_control_socket_is_removed(self):
        original_cwd=Path.cwd()
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);control=root/'core/control';control.mkdir(parents=True,mode=0o700)
            endpoint=control/'service.sock';real_socket=journey.socket.socket
            def bound(path):
                server=real_socket(journey.socket.AF_UNIX,journey.socket.SOCK_STREAM)
                with journey.contextlib.chdir(path.parent):server.bind(path.name)
                path.chmod(0o700)
                return server
            with mock.patch.object(journey,'ROOT',root):
                self.assertFalse(journey.prepare_control_socket(control))
                stale=bound(endpoint);stale.close()
                self.assertTrue(journey.prepare_control_socket(control))
                self.assertFalse(endpoint.exists())
                with bound(endpoint) as live:
                    live.listen(1);identity=endpoint.stat().st_ino
                    with self.assertRaisesRegex(RuntimeError,'SOCKET_LIVE_OR_UNCERTAIN'):
                        journey.prepare_control_socket(control)
                    self.assertEqual(endpoint.stat().st_ino,identity)
                    accepted,_=live.accept()
                    with accepted:self.assertEqual(journey.receive_executor_request(accepted),(None,[]))
                self.assertTrue(journey.prepare_control_socket(control))
                endpoint.write_bytes(b'preserve')
                with self.assertRaisesRegex(RuntimeError,'SOCKET_METADATA'):
                    journey.prepare_control_socket(control)
                self.assertEqual(endpoint.read_bytes(),b'preserve');endpoint.unlink()
                owner=root/'restored/bob/owner-1.sock';owner.parent.mkdir(parents=True)
                with bound(owner):
                    identity=owner.stat().st_ino;endpoint.symlink_to(owner)
                    with self.assertRaisesRegex(RuntimeError,'SOCKET_METADATA'):
                        journey.prepare_control_socket(control)
                    self.assertTrue(endpoint.is_symlink());endpoint.unlink()
                    with self.assertRaisesRegex(RuntimeError,'CONTROL_DIRECTORY'):
                        journey.prepare_control_socket(owner.parent)
                    self.assertEqual(owner.stat().st_ino,identity)
                stale=bound(endpoint);stale.close()
                control.chmod(0o755)
                with self.assertRaisesRegex(RuntimeError,'PRIVATE_DIRECTORY'):
                    journey.prepare_control_socket(control)
                self.assertTrue(endpoint.is_socket());control.chmod(0o700)
                class ReplacedProbe:
                    def __enter__(self):self.probe=real_socket(journey.socket.AF_UNIX,journey.socket.SOCK_STREAM);return self
                    def __exit__(self,*unused):self.probe.close()
                    def settimeout(self,value):self.probe.settimeout(value)
                    def connect_ex(self,name):
                        result=self.probe.connect_ex(name)
                        self_test.assertEqual(result,journey.errno.ECONNREFUSED)
                        endpoint.rename(control/'old-stale.sock')
                        replacement=bound(endpoint);replacement.close()
                        return result
                self_test=self
                with mock.patch.object(journey.socket,'socket',return_value=ReplacedProbe()):
                    with self.assertRaisesRegex(RuntimeError,'SOCKET_CHANGED'):
                        journey.prepare_control_socket(control)
                self.assertTrue(endpoint.is_socket())
                self.assertTrue((control/'old-stale.sock').is_socket())
                left,right=journey.socket.socketpair()
                try:
                    left.sendall(b'X')
                    with self.assertRaisesRegex(RuntimeError,'SUPERVISOR_FD_FRAME'):
                        journey.receive_executor_request(right)
                finally:left.close();right.close()
        self.assertEqual(Path.cwd(),original_cwd)


class OperationalExtensionTests(unittest.TestCase):
    def scaffold(self,root):
        def save(name,value):
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(journey.base.encoded(value));return path
        def pin(name,raw):
            path=root/'objects'/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(0o500)
            return dict(path=str(path),sha256_hex=journey.sha(path))
        old={name:pin(name,name.encode()) for name in journey.WORKERS|{'helper','wallet','supplemental_verifier'}}
        old['verifier']=pin('primary',b'primary')
        context=dict(candidate_identity=dict(transaction_id_hex='11'*32,candidate_sha256='22'*32,proof_sha256='33'*32))
        save(journey.PROTECTED_HANDOVER_TIME_STARTUP_SELECTION,dict(roles=old,context=context))
        roles=copy.deepcopy(old)
        for name in journey.OPERATIONAL_MUTABLE_ROLES:roles[name]=pin('current-'+name,('current-'+name).encode())
        roles['current_discovery']=copy.deepcopy(roles['provider'])
        driver=pin('current-driver',(journey.C/'scripts/cec-lab').read_bytes())
        roles['_build_metadata']=dict(actual_build_ids='bound by separately validated artifact manifests',
            compiled_contents_equal_committed_head='a'*40,production_compiled_source=dict(source_head='a'*40,source_files={}),
            host_execution=dict(driver=driver,generator=roles['generator'],source_head='a'*40,driver_source_sha256=driver['sha256_hex']))
        save(journey.OPERATIONAL_BASE_PERMIT,dict(original_approved_data=True))
        save(journey.OPERATIONAL_PERMIT,dict(approved_data=True))
        decision_path=save(journey.OPERATIONAL_DECISION,dict(consumed_handover_marker_sha256='44'*32))
        save(journey.OPERATIONAL_STOPPED,dict(retained_inventory=True,failure_receipt_sha256='ee'*32,
            checkpoint_height=4081,checkpoint_block_hash_hex='a1'*32,checkpoint_state_hash_hex='b2'*32))
        save(journey.OPERATIONAL_BASE_QUERY,dict(completion_authority=dict(boot_id='original',supplement=[0]*32,
            started_monotonic_ns=1,action_deadline_monotonic_ns=2,bounds=dict(start_unix=1,deadline_unix=2,max_height=4607,max_ticks=64))))
        save(journey.OPERATIONAL_BASE_PIN,dict(original_pin=True))
        adopted=dict(schema='cec-swaps-s08-operational-reader-adoption-v1',root=str(root),owner_decision_sha256=journey.sha(decision_path),
            permit_sha256=journey.sha(root/journey.OPERATIONAL_PERMIT),permit_digest_hex='55'*32,
            enrolled_primary_sha256=old['verifier']['sha256_hex'],adopted_reader_sha256=roles['supplemental_verifier']['sha256_hex'],
            supplemental_sha256=roles['supplemental_verifier']['sha256_hex'],scope='READER_IMPLEMENTATION_ONLY_FOR_APPROVED_EXTENSION',
            source_head='a'*40,production_compiled_source_json_sha256=journey.base.hashlib.sha256(journey.base.encoded(roles['_build_metadata']['production_compiled_source'])).hexdigest(),
            authority_basis='EXISTING_STANDING_COMPLETION_GRANT_AND_APPROVED_OPERATIONAL_EXTENSION')
        adoption_path=save(journey.OPERATIONAL_READER_ADOPTION,adopted)
        roles['_build_metadata']['reader_adoption']=dict(path=str(adoption_path),sha256_hex=journey.sha(adoption_path))
        save(journey.OPERATIONAL_ROLES,roles)
        selected=dict(schema='cec-swaps-s08-operational-extension-selection-v1',root=str(root),
            owner_decision_sha256=journey.sha(decision_path),source_head='a'*40,stopped_reconciliation_sha256=journey.sha(root/journey.OPERATIONAL_STOPPED),
            permit=dict(path=str(root/journey.OPERATIONAL_PERMIT),sha256_hex=journey.sha(root/journey.OPERATIONAL_PERMIT)),
            roles=dict(path=str(root/journey.OPERATIONAL_ROLES),sha256_hex=journey.sha(root/journey.OPERATIONAL_ROLES)),node=roles['node'],generator=roles['generator'])
        save(journey.OPERATIONAL_SELECTION,selected)
        now=journey.time.monotonic_ns();unix=int(journey.time.time())
        save(journey.OPERATIONAL_PRIOR_SELECTION,dict(retained_selection=True))
        save(journey.OPERATIONAL_PRIOR_CLOCK,dict(expired_original_clock=True))
        save(journey.OPERATIONAL_HOST_FAILURE,dict(original_no_effect_failure=True))
        master=dict(schema='cec-swaps-s08-owner-five-additional-runs-v1',status='APPROVED',root=str(root),
            authorized_additional_runs=5,limit_adjustments_authorized=True,authorization_reply=journey.OPERATIONAL_MASTER_REPLY,
            authorization_request='Actual request for five retained runs',new_claim_proof_allowed=False,
            financial_scope='EXACT_ORIGINAL_CLAIM_AND_EXACT_PAYOUT_ONWARD',original_command_id=journey.C1_COMMAND,
            native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE)
        save(journey.OPERATIONAL_MASTER,master)
        save(journey.OPERATIONAL_PRIOR_RUN,dict(schema='cec-swaps-s08-authorized-run-started-v1',authorization_sha256=journey.sha(root/journey.OPERATIONAL_MASTER),
            authorized_run_ordinal=4,maximum_runs=5,remaining_additional_runs=1,clock_sha256=journey.sha(root/journey.OPERATIONAL_PRIOR_CLOCK),
            selection_sha256=journey.sha(root/journey.OPERATIONAL_PRIOR_SELECTION)))
        approval=dict(schema='cec-swaps-s08-operational-extension-time-owner-decision-v1',root=str(root),status='APPROVED',
            scope='EXACT_ORIGINAL_OPERATIONAL_RUN5_SUCCESSOR',successor_permit_sha256=journey.sha(root/journey.OPERATIONAL_PERMIT),
            max_handovers=14,max_native_height=5120,monitor_max_height=5119,explicit_allowance_approval=True,new_independent_user_reply=False,
            authorization_request=master['authorization_request'],authorization_reply=master['authorization_reply'],
            authorization_record_sha256=journey.sha(root/journey.OPERATIONAL_MASTER),authorized_run_count=5,authorized_run_ordinal=5,
            base_query_sha256=journey.sha(root/journey.OPERATIONAL_BASE_QUERY),base_pin_sha256=journey.sha(root/journey.OPERATIONAL_BASE_PIN),
            prior_selection_sha256=journey.sha(root/journey.OPERATIONAL_PRIOR_SELECTION),prior_clock_sha256=journey.sha(root/journey.OPERATIONAL_PRIOR_CLOCK),
            failure_receipt_sha256='ee'*32,budget_seconds=10800,action_seconds=10200,cleanup_reserve_seconds=600,
            original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,trade_id_hex=journey.C1_TRADE,
            new_claim_proof_allowed=False,new_financial_command_allowed=False,preserve_prior_clocks_and_consumed_records=True)
        save(journey.OPERATIONAL_TIME_OWNER,approval)
        clock=dict(schema='cec-swaps-s08-operational-extension-clock-v6',root=str(root),owner_decision_sha256=selected['owner_decision_sha256'],
            selection_sha256=journey.sha(root/journey.OPERATIONAL_SELECTION),permit_sha256=selected['permit']['sha256_hex'],
            time_owner_decision_sha256=journey.sha(root/journey.OPERATIONAL_TIME_OWNER),master_authorization_sha256=journey.sha(root/journey.OPERATIONAL_MASTER),
            run_ordinal=5,predecessor_clock_sha256=journey.OPERATIONAL_INSTALLED_CLOCK_SHA,checkpoint_height=4081,
            checkpoint_block_hash_hex='a1'*32,checkpoint_state_hash_hex='b2'*32,boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=now,action_deadline_monotonic_ns=now+10200*10**9,
            deadline_monotonic_ns=now+10800*10**9,start_unix=unix,action_deadline_unix=unix+10200,deadline_unix=unix+10800,budget_seconds=10800,cleanup_reserve_seconds=600)
        helper=dict(schema='cec-swaps-s08-operational-extension-verified-v1',status='VERIFIED_OPERATIONAL_EXTENSION_DATA',
            permit_file_sha256=selected['permit']['sha256_hex'],native_directory=str(root/'native'),anchor_height=4081,base_permit_sha256=journey.sha(root/journey.OPERATIONAL_BASE_PERMIT),
            base_permit_digest_hex=journey.OPERATIONAL_BASE_PERMIT_DIGEST,
            max_handovers=14,max_native_height=5120,monitor_max_height=5119,permit_digest_hex='55'*32,
            clock_started=False,writer_opened=False,financial_authority=False)
        return save,selected,roles,clock,helper,old['verifier']['sha256_hex']

    def patches(self,root,selected,primary):
        stack=journey.contextlib.ExitStack()
        stack.enter_context(mock.patch.object(journey,'ROOT',root))
        stack.enter_context(mock.patch.object(journey,'OPERATIONAL_OWNER_SHA',selected['owner_decision_sha256']))
        stack.enter_context(mock.patch.object(journey,'C1_PRIMARY_SHA',primary))
        stack.enter_context(mock.patch.object(journey,'OPERATIONAL_PERMIT_SHA',selected['permit']['sha256_hex']))
        stack.enter_context(mock.patch.object(journey,'OPERATIONAL_BASE_PERMIT_SHA',journey.sha(root/journey.OPERATIONAL_BASE_PERMIT)))
        stack.enter_context(mock.patch.object(journey,'OPERATIONAL_PERMIT_DIGEST','55'*32))
        stack.enter_context(mock.patch.object(journey,'OPERATIONAL_PRIOR_SELECTION_SHA',journey.sha(root/journey.OPERATIONAL_PRIOR_SELECTION)))
        stack.enter_context(mock.patch.object(journey,'OPERATIONAL_PRIOR_CLOCK_SHA',journey.sha(root/journey.OPERATIONAL_PRIOR_CLOCK)))
        stack.enter_context(mock.patch.object(journey,'OPERATIONAL_FAILURE_SHA',journey.sha(root/journey.OPERATIONAL_HOST_FAILURE)))
        for name,file in (('OPERATIONAL_MASTER_SHA',journey.OPERATIONAL_MASTER),('OPERATIONAL_BASE_QUERY_SHA',journey.OPERATIONAL_BASE_QUERY),('OPERATIONAL_BASE_PIN_SHA',journey.OPERATIONAL_BASE_PIN)):
            stack.enter_context(mock.patch.object(journey,name,journey.sha(root/file)))
        stack.enter_context(mock.patch.object(journey,'_operational_source_head',return_value='a'*40))
        return stack

    def test_actual_helper_factory_roles_and_changed_selection_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
            with self.patches(root,selected,primary):
                run=mock.Mock();run.select_s08_operational_extension.return_value=helper
                token=journey.VerifiedOperationalExtension.from_run(run)
                self.assertEqual(journey.operational_extension_height_bounds(token),(5120,5119))
                run.select_s08_operational_extension.assert_called_once_with(root/journey.OPERATIONAL_SELECTION,journey.sha(root/journey.OPERATIONAL_SELECTION))
                with self.assertRaisesRegex(RuntimeError,'COMMON_VERIFIER_REQUIRED'):journey.VerifiedOperationalExtension(helper)
                crossed=copy.deepcopy(roles);crossed['escrow']=roles['wallet_test']
                with self.assertRaisesRegex(RuntimeError,'UNAFFECTED_ROLE_PINS'):journey.operational_roles(crossed)
                helper['writer_opened']=True
                with self.assertRaisesRegex(RuntimeError,'ACTUAL_HELPER_DATA'):journey.VerifiedOperationalExtension.from_run(run)
                save(journey.OPERATIONAL_SELECTION,dict(selected,source_head='b'*40))
                with self.assertRaisesRegex(RuntimeError,'CURRENT_SELECTION_BINDING'):journey.operational_extension_height_bounds(token)

    def test_direct_host_and_node_selection_contracts_refuse_crossed_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
            lab=journey.base.module('s08_r4_pure_lab',journey.C/'scripts/cec-lab')
            host=roles['_build_metadata']['host_execution']
            with self.patches(root,selected,primary):
                self.assertEqual(journey.operational_host_execution(roles['_build_metadata'],roles),host)
                self.assertEqual(lab.s08_operational_host_execution(roles,selected,host['driver_source_sha256']),host)
                for field in ('driver','generator','source_head','driver_source_sha256'):
                    bad=copy.deepcopy(roles)
                    bad['_build_metadata']['host_execution'][field]=roles['wallet_test'] if field in ('driver','generator') else 'crossed'
                    with self.assertRaises(RuntimeError):journey.operational_host_execution(bad['_build_metadata'],bad)
                    with self.assertRaises(lab.LabError):lab.s08_operational_host_execution(bad,selected,host['driver_source_sha256'])
            chosen=dict(path=root/journey.OPERATIONAL_SELECTION,sha256='ab'*32,value=selected)
            node=dict(kind='node',s08_operational_selection_path=str(chosen['path']),s08_operational_selection_sha256=chosen['sha256'],
                node_binary_sha256=selected['node']['sha256_hex'],executable=selected['node']['path'])
            self.assertTrue(lab.s08_operational_node_process_matches(node,chosen))
            for key in node:
                bad=dict(node);bad.pop(key)
                self.assertFalse(lab.s08_operational_node_process_matches(bad,chosen))
            self.assertFalse(lab.s08_operational_node_process_matches(dict(node,node_binary_sha256='crossed'),chosen))



    def test_actual_history_producer_adds_checked_permit_without_rewriting_old_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
            block=dict(block=dict(header=dict(validators_hash='same',next_validators_hash='same')))
            for height in (1,2):
                save(f'history/block-{height}.json',block)
                save(f'history/commit-{height}.json',dict(signed_height=height))
                save(f'history/replay-{height}.json',dict(state_hash_hex='aa',root_hex='bb',tree_size=height,engine_block_hash_hex='cc'))
            class Checkpoint:
                pass
            cp=Checkpoint();cp.block=(root/'history/block-2.json').read_bytes();cp.commit=(root/'history/commit-2.json').read_bytes()
            value=object.__new__(journey.Journey);value.roles=roles;value.history_server=None;value.operational_extension=None
            value.runtime=dict(history_address='127.0.0.1:19457')
            value.lab=type('Lab',(),dict(checkpoints=type('Types',(),dict(Checkpoint=Checkpoint))))()
            calls=[]
            class Process:
                def poll(self):return None
            class Capture:
                deadline_ns=journey.time.monotonic_ns()+60*10**9
                def spawn(self,label,argv):calls.append(argv);return Process(),root
            value.capture=Capture();value.run=type('Run',(),dict(public_request=lambda *args,**kwargs:cp))()
            value.until=lambda action,predicate,*args,**kwargs:journey.need(predicate(action()),'test-history-service')
            with self.patches(root,selected,primary),mock.patch.object(journey.base,'ROOT',root):
                journey.native.history_helpers.Journey.start_recovery_history(value,2)
                ordinary=root/'history-service/prefix-2/manifest.json';before=ordinary.read_bytes()
                self.assertNotIn('operational_extension_hex',journey.read(ordinary))
                run=mock.Mock();run.select_s08_operational_extension.return_value=helper
                value.operational_extension=journey.VerifiedOperationalExtension.from_run(run)
                value.history_server=None
                journey.native.history_helpers.Journey.start_recovery_history(value,2)
                manifest=Path(calls[-1][calls[-1].index('--manifest')+1]);extended=journey.read(manifest)
                self.assertNotEqual(manifest,ordinary)
                self.assertEqual(extended['operational_extension_hex'],(root/journey.OPERATIONAL_PERMIT).read_bytes().hex())
                self.assertEqual(before,ordinary.read_bytes())
                self.assertEqual(calls[-1][0],roles['history']['path'])
                self.assertEqual(calls[-1][calls[-1].index('--manifest-sha256')+1],journey.sha(manifest))
                value.history_server=None;value.operational_extension=dict(max_height=5120)
                with self.assertRaisesRegex(RuntimeError,'VALIDATED_SELECTION_REQUIRED'):
                    journey.native.history_helpers.Journey.start_recovery_history(value,2)
                self.assertEqual(before,ordinary.read_bytes())

    def test_new_allowance_is_required_only_for_clock_not_offline_role_preparation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
            approval=journey.read(root/journey.OPERATIONAL_TIME_OWNER)
            old=(root/journey.OPERATIONAL_PRIOR_CLOCK).read_bytes()
            with self.patches(root,selected,primary),mock.patch.object(journey,'operational_stopped',return_value=dict(receipt_sha256=selected['stopped_reconciliation_sha256'])):
                (root/journey.OPERATIONAL_TIME_OWNER).unlink()
                self.assertEqual(journey.operational_roles(roles)['verifier'],roles['verifier'])
                self.assertEqual(journey.operational_selection(),selected)
                with self.assertRaisesRegex(RuntimeError,'NEW_TIME_APPROVAL_REQUIRED'):journey.start_operational_clock(selected)
                self.assertFalse((root/journey.OPERATIONAL_CLOCK).exists())
                for key,value in (('new_independent_user_reply',True),('explicit_allowance_approval',False),('prior_clock_sha256','00'*32),('budget_seconds',7200),('native_command_hex','00'*32)):
                    save(journey.OPERATIONAL_TIME_OWNER,dict(approval,**{key:value}))
                    with self.assertRaisesRegex(RuntimeError,'EXACT_MASTER_RUN5_ALLOCATION'):journey.start_operational_clock(selected)
                    self.assertFalse((root/journey.OPERATIONAL_CLOCK).exists())
                save(journey.OPERATIONAL_TIME_OWNER,approval)
                made=journey.start_operational_clock(selected)
                self.assertEqual(made['schema'],'cec-swaps-s08-operational-extension-clock-v6')
                self.assertEqual(made['time_owner_decision_sha256'],journey.sha(root/journey.OPERATIONAL_TIME_OWNER))
                self.assertEqual((root/journey.OPERATIONAL_PRIOR_CLOCK).read_bytes(),old)
                with self.assertRaises(RuntimeError):journey.start_operational_clock(selected)
                for bad in (dict(made,schema='cec-swaps-s08-operational-extension-clock-v1'),dict(made,time_owner_decision_sha256='00'*32)):
                    with self.assertRaises(RuntimeError):journey.validate_operational_clock(bad)

    def test_reader_adoption_binds_actual_supplement_and_preserves_enrolled_primary(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
            path=root/journey.OPERATIONAL_READER_ADOPTION;original=journey.read(path)
            with self.patches(root,selected,primary):
                self.assertEqual(journey.operational_roles(roles)['verifier']['sha256_hex'],primary)
                for change in ('missing','extra','primary','reader','permit','identity','source','compiled','authority','duplicate'):
                    with self.subTest(change=change):
                        bad=copy.deepcopy(roles);adopted=copy.deepcopy(original)
                        if change=='missing':bad['_build_metadata'].pop('reader_adoption')
                        elif change=='extra':adopted['reader_build_id']='must-not-create-a-cycle'
                        elif change=='primary':adopted['enrolled_primary_sha256']=roles['supplemental_verifier']['sha256_hex']
                        elif change=='reader':adopted['adopted_reader_sha256']=primary
                        elif change=='permit':adopted['permit_sha256']='00'*32
                        elif change=='identity':adopted['permit_digest_hex']='00'*32
                        elif change=='source':adopted['source_head']='b'*40
                        elif change=='compiled':bad['_build_metadata']['production_compiled_source']['source_files']['crossed.rs']='ff'*32
                        elif change=='authority':adopted['authority_basis']='NEW_INDEPENDENT_REPLY'
                        # Pretty unique JSON is accepted, duplicate keys refuse even
                        # when the enclosing raw-file hash was freshly pinned.
                        path.write_text(json.dumps(adopted,indent=2))
                        if change=='duplicate':path.write_text('{"schema":"first",'+path.read_text()[1:])
                        if change!='missing':bad['_build_metadata']['reader_adoption']['sha256_hex']=journey.sha(path)
                        with self.assertRaisesRegex(RuntimeError,'READER_ADOPTION'):
                            journey.operational_roles(bad)
                save(journey.OPERATIONAL_READER_ADOPTION,original)
                roles['_build_metadata']['reader_adoption']['sha256_hex']=journey.sha(path)
                self.assertEqual(journey.operational_reader_adoption(roles['_build_metadata'],roles),original)
                self.assertFalse((root/journey.OPERATIONAL_CLOCK).exists())

    def test_inherited_history_uses_selected_bound_and_historical_default(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
            history=root/'history';history.mkdir()
            class Checkpoint:
                height=4100
                block=journey.base.encoded(dict(block=dict(header=dict(validators_hash='same',next_validators_hash='same'))))
                commit=b'authentic-checkpoint-shape'
                replay=type('Replay',(),dict(state_hash=b's'*32,root=b'r'*32,tree_size=4100,engine_block_hash=b'e'*32))()
            value=object.__new__(journey.Journey);value.lab=type('Lab',(),dict(checkpoints=type('Types',(),dict(Checkpoint=Checkpoint))))()
            value.until=lambda action,predicate,*args,**kwargs:journey.need(predicate(action()),'test-stable-history')
            calls=[]
            def api(index,operation,**kwargs):
                calls.append((operation,kwargs))
                return dict(height=4102) if operation=='get_health' else Checkpoint()
            value.api=api
            actual_exists=Path.exists
            def exists(path):
                if path.parent==history and path.stem.split('-')[0] in ('block','commit','replay') and path.stem.split('-')[-1].isdigit() and int(path.stem.split('-')[-1])<4100:return True
                return actual_exists(path)
            with self.patches(root,selected,primary),mock.patch.object(journey.base,'ROOT',root),mock.patch.object(Path,'exists',exists):
                with self.assertRaisesRegex(RuntimeError,'FINITE_HISTORY'):journey.native.history_helpers.Journey.history(value,4100)
                run=mock.Mock();run.select_s08_operational_extension.return_value=helper
                value.operational_extension=journey.VerifiedOperationalExtension.from_run(run)
                journey.native.history_helpers.Journey.history(value,4100)
                self.assertEqual(journey.read(history/'replay-4100.json')['tree_size'],4100)
                self.assertEqual([r for r in calls if r[0]=='get_checkpoint'],[('get_checkpoint',dict(height=4100))])
                with self.assertRaisesRegex(RuntimeError,'FINITE_HISTORY'):journey.native.history_helpers.Journey.history(value,5121)

    def test_finite_new_clock_and_subordinate_phase_preserve_old_expired_clocks(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
            old=save(journey.PROTECTED_HANDOVER_TIME_STARTUP_CLOCK,dict(expired=True));old_bytes=old.read_bytes()
            with self.patches(root,selected,primary),mock.patch.object(journey,'validate_protected_claim_clock',side_effect=AssertionError('old clock selected')):
                save(journey.OPERATIONAL_CLOCK,clock)
                self.assertEqual(journey.validate_operational_clock(clock),(clock['deadline_monotonic_ns'],clock['action_deadline_monotonic_ns']))
                env=dict(journey.operational_environment(),CEC_SWAPS_S08_PHASE='operational-extension-continue',CEC_SWAPS_S08_TRADE=journey.C1_TRADE,
                    CEC_NAM_PHASE_DEADLINE_NS=str(clock['action_deadline_monotonic_ns']))
                journey.require_operational_env(env)
                for change in ('selection','permit','budget','boot','expired','subordinate','oldenv','phase','master','ordinal','checkpoint','old-schema'):
                    with self.subTest(change=change):
                        bad=copy.deepcopy(clock);bad_env=copy.deepcopy(env)
                        if change=='selection':bad['selection_sha256']='00'*32
                        elif change=='permit':bad['permit_sha256']='00'*32
                        elif change=='budget':bad['budget_seconds']=7200
                        elif change=='boot':bad['boot_id']='crossed'
                        elif change=='master':bad['master_authorization_sha256']='00'*32
                        elif change=='ordinal':bad['run_ordinal']=4
                        elif change=='checkpoint':bad['checkpoint_state_hash_hex']='ff'*32
                        elif change=='old-schema':bad['schema']='cec-swaps-s08-operational-extension-clock-v2'
                        elif change=='expired':
                            with self.assertRaises(RuntimeError):journey.validate_operational_clock(bad,now=bad['action_deadline_monotonic_ns'],unix=bad['action_deadline_unix'])
                            continue
                        elif change=='subordinate':bad_env['CEC_NAM_PHASE_DEADLINE_NS']=str(clock['action_deadline_monotonic_ns']+1)
                        elif change=='oldenv':bad_env['CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK']=str(old)
                        else:bad_env['CEC_SWAPS_S08_PHASE']='monitor-tick'
                        with self.assertRaises(RuntimeError):
                            journey.require_operational_env(bad_env) if change in ('subordinate','oldenv','phase') else journey.validate_operational_clock(bad)
                self.assertEqual(old.read_bytes(),old_bytes)

    def test_source_denied_core_view_selects_new_parent_and_only_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
            save(journey.OPERATIONAL_CLOCK,clock)
            save(journey.PROTECTED_HANDOVER_TIME_QUERY,dict(retained_predecessor_candidate=True))
            for name in journey.OPERATIONAL_RETAINED_METADATA:save(name,dict(retained_metadata=name))
            for name in ('owners.json','runtime.json','limits.json','original-owner-offline.json'):save(name,{})
            def file(name):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'public-bound-record');return path
            for name in ('core/data','native/profile','q/routes'):(root/name).mkdir(parents=True,exist_ok=True)
            for name in ('manifest.json','engine-genesis.json','pndr-local-authorization.json'):file('native/'+name)
            for name in ('c.sock','enrollment','own-receive-enrollment','original-recovery-kit','sa/config','sb/config','ra/config','rb/config','sa/m.sock','sb/m.sock','ra/m.sock','rb/m.sock'):file('q/'+name)
            for name in ('clock','tools/bitcoin-cli','tools/bitcoind','w/bob/private','w/carol/private','original-note-selection.json'):file(name)
            core=type('Core',(),dict(TOOLS=root/'tools'))()
            with self.patches(root,selected,primary),mock.patch.object(journey,'core_module',return_value=core):
                args,view=journey.service_mounts({name:row for name,row in roles.items() if name!='_build_metadata'})
                manifest=journey.read(view/'control/selection.json');journey.require_service_selection(manifest)
                self.assertEqual(manifest['parent_sha256'],journey.sha(root/journey.OPERATIONAL_CLOCK))
                self.assertEqual(manifest['deadline_monotonic_ns'],clock['action_deadline_monotonic_ns'])
                for name in (*journey.OPERATIONAL_RETAINED_METADATA,journey.OPERATIONAL_BASE_PERMIT,journey.OPERATIONAL_SELECTION,journey.OPERATIONAL_CLOCK,journey.OPERATIONAL_PERMIT,journey.OPERATIONAL_ROLES,journey.PROTECTED_HANDOVER_TIME_QUERY,journey.OPERATIONAL_READER_ADOPTION,journey.OPERATIONAL_TIME_OWNER,journey.OPERATIONAL_PRIOR_SELECTION,journey.OPERATIONAL_PRIOR_CLOCK):
                    self.assertEqual((view/'root'/name).read_bytes(),(root/name).read_bytes())
                for forbidden in ('w/bob','w/carol','original-note-selection.json','/proc/1/root'):
                    self.assertFalse(any(forbidden in arg for arg in args),forbidden)
                with self.assertRaisesRegex(RuntimeError,'EXACT_CORE_PARENT'):journey.require_service_selection(dict(manifest,parent_sha256='expired-clock'))
                with journey.operational_environment_scope():self.assertTrue(all(journey.os.environ[k]==v for k,v in journey.operational_environment().items()))

    def test_strict_query_pins_actual_inner_grant_and_consumed_new_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
            save(journey.OPERATIONAL_CLOCK,clock)
            grant=dict(boot_id=clock['boot_id'],supplement=list(bytes.fromhex(journey.sha(root/journey.OPERATIONAL_CLOCK))),
                started_monotonic_ns=clock['started_monotonic_ns']+1000*10**9,action_deadline_monotonic_ns=clock['started_monotonic_ns']+7600*10**9,
                bounds=dict(start_unix=clock['start_unix']+1000,deadline_unix=clock['start_unix']+7600,max_height=5119,max_ticks=64))
            query=dict(schema='cec-swaps-s08-operational-extension-query-v1',original_command_id=journey.C1_COMMAND,native_command_hex=journey.C1_NATIVE_COMMAND,
                trade_id_hex=journey.C1_TRADE,transaction_id_hex='11'*32,candidate_sha256='22'*32,proof_sha256='33'*32,
                selection_sha256=journey.sha(root/journey.OPERATIONAL_SELECTION),supplement_sha256=journey.sha(root/journey.OPERATIONAL_CLOCK),
                operational_extension_identity='55'*32,predecessor_consumed_marker_sha256='44'*32,initial_protection=True,signed_stage_verified=True,
                retained_time_installed=True,financial_command_issued=False,completion_authority=grant,
                base_operational_completion_digest='66'*32,effect_lease_digest='77'*32,predecessor_effect_lease_digest=None,base_query_sha256=journey.sha(root/journey.OPERATIONAL_BASE_QUERY),
                base_pin_sha256=journey.sha(root/journey.OPERATIONAL_BASE_PIN),master_authorization_sha256=journey.sha(root/journey.OPERATIONAL_MASTER),run_ordinal=5,
                observation=dict(status='PASS',source_bound=True,saved_policies_valid=True,service_credit_authorization_verified=True,
                    current_height=4082,owner_actor_started=False,proof_jobs_started=0,network_jobs_started=0))
            path=save(journey.OPERATIONAL_QUERY,query)
            pin=dict(schema='cec-swaps-s08-operational-effect-lease-pin-v1',
                base_pin=dict(path=str(root/journey.OPERATIONAL_BASE_PIN),sha256_hex=journey.sha(root/journey.OPERATIONAL_BASE_PIN)),
                base_query=dict(path=str(root/journey.OPERATIONAL_BASE_QUERY),sha256_hex=journey.sha(root/journey.OPERATIONAL_BASE_QUERY)),clock=dict(path=str(root/journey.OPERATIONAL_CLOCK),sha256_hex=journey.sha(root/journey.OPERATIONAL_CLOCK)),
                query=dict(path=str(path),sha256_hex=journey.sha(path)),permit=selected['permit'],execution_selection=dict(path=str(root/journey.OPERATIONAL_SELECTION),sha256_hex=journey.sha(root/journey.OPERATIONAL_SELECTION)))
            pin_path=save(journey.OPERATIONAL_LEASE_PIN,pin);(root/journey.OPERATIONAL_BASE_PIN).with_suffix('.used').write_bytes(journey.sha(root/journey.OPERATIONAL_BASE_PIN).encode())
            with self.patches(root,selected,primary):
                run=mock.Mock();run.select_s08_operational_extension.return_value=helper;token=journey.VerifiedOperationalExtension.from_run(run)
                self.assertEqual(journey.load_operational_query(0,token),query)
                # Both actual SDK projections are valid: the Run 2 row can be
                # absent or already durable after an uncertain archive reply.
                for predecessor in (None,'88'*32):
                    emitted=dict(query,predecessor_effect_lease_digest=predecessor)
                    save(journey.OPERATIONAL_QUERY,emitted)
                    pin['query']['sha256_hex']=journey.sha(path);save(journey.OPERATIONAL_LEASE_PIN,pin)
                    self.assertEqual(journey.load_operational_query(0,token),emitted)
                for predecessor in ('00'*32,'88'*31,'G'*64,7,False,[]):
                    bad=dict(query,predecessor_effect_lease_digest=predecessor)
                    save(journey.OPERATIONAL_QUERY,bad)
                    with self.subTest(predecessor=predecessor),self.assertRaisesRegex(RuntimeError,'CHECKED_ORIGINAL_QUERY'):
                        journey.load_operational_query(0,token)
                missing=dict(query);missing.pop('predecessor_effect_lease_digest');save(journey.OPERATIONAL_QUERY,missing)
                with self.assertRaisesRegex(RuntimeError,'CHECKED_ORIGINAL_QUERY'):journey.load_operational_query(0,token)
                for change in ('unknown-root','candidate','inner-too-long','outside-outer','old-height','unsafe-observation','master','base-query','row-change'):
                    with self.subTest(change=change):
                        bad=copy.deepcopy(query)
                        if change=='unknown-root':bad['status']='PASS'
                        elif change=='candidate':bad['candidate_sha256']='ff'*32
                        elif change=='inner-too-long':bad['completion_authority']['started_monotonic_ns']-=10**9
                        elif change=='outside-outer':bad['completion_authority']['action_deadline_monotonic_ns']=clock['action_deadline_monotonic_ns']+1
                        elif change=='old-height':bad['completion_authority']['bounds']['max_height']=4095
                        elif change=='master':bad['master_authorization_sha256']='00'*32
                        elif change=='base-query':bad['base_query_sha256']='00'*32
                        elif change=='row-change':bad['completion_authority']['bounds']['max_ticks']=65
                        else:bad['observation']['source_bound']=False
                        save(journey.OPERATIONAL_QUERY,bad)
                        with self.assertRaises(RuntimeError):journey.load_operational_query(0,token)

    def test_actual_operational_execution_times_its_own_profile_and_preserves_startup_error(self):
        for retry_probe,fails in ((False,False),(False,True),(True,False),(True,True)):
            with self.subTest(retry_probe=retry_probe,preopen_failure=fails),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root)
                if retry_probe:
                    save(journey.OPERATIONAL_CLOCK,clock)
                    save(journey.OPERATIONAL_PROBE_STOPPED,dict(checkpoint_height=4082))
                original_clock=(root/journey.OPERATIONAL_CLOCK).read_bytes() if retry_probe else None
                correction_pin=dict(path=str(root/journey.OPERATIONAL_PROBE_CORRECTION),sha256_hex='cd'*32) if retry_probe else None
                save('clock-origin.json',dict(unix_seconds=int(journey.time.time())))
                save('limits.json',dict(funded_seconds=100000))
                save('offline-validation.json',dict(status='PASS',clocks_started=False,native_services_started=False,actual_epoch_blocks=5))
                value=object.__new__(journey.Journey);value.operational_extension=object();value.operational_selection=selected
                value.operational_artifact_setup_seconds=1.5;value.capture=mock.Mock();value.roles=roles;value.run=mock.Mock();value.lab=mock.Mock()
                value.native_height_bounds=lambda:(5120,5119)
                for name in ('clock','lifecycle','require_operational_headroom','require_operational_node_activation','until',
                             'history','start_recovery_history','start_providers','resume_activated_monitor','shutdown','verify_final'):
                    setattr(value,name,mock.Mock())
                value.height=mock.Mock(side_effect=[4081,4083])
                core=mock.Mock();core.LocalCore.return_value=journey.contextlib.nullcontext(mock.Mock(validate=lambda:{}))
                probe=mock.Mock();events=[]
                probe.run.side_effect=lambda:(events.append('smoke-pass') or dict(blocks=[dict(height=4091)]))
                value.history.side_effect=lambda *_:events.append('history')
                value.start_providers.side_effect=lambda:events.append('providers')
                def preopen(*args,**kwargs):
                    if fails:raise RuntimeError('ORIGINAL_PREOPEN_DIAGNOSIS')
                    kwargs['engine_records'].extend([dict(kind='engine') for _ in range(4)])
                    return [dict(kind='node') for _ in range(4)]
                def profile(*args,**kwargs):events.append('offline-profile')
                def start(*args,**kwargs):events.append('start-clock');return clock
                with self.patches(root,selected,primary),journey.contextlib.ExitStack() as stack:
                    stopped=mock.Mock(return_value={})
                    for name,replacement in dict(operational_stopped=stopped,phase=profile,start_operational_clock=start,
                            operational_probe_correction=lambda *args,**kwargs:dict(clock_sha256='ab'*32),
                            validate_operational_clock=lambda _: (clock['deadline_monotonic_ns'],clock['action_deadline_monotonic_ns']),
                            core_module=lambda:core,operational_environment_scope=journey.contextlib.nullcontext,
                            fresh_s08_profile_handoff=lambda *args:{'status':'PASS'},
                            protected_handover_preopen_deadlines=lambda deadline,**kwargs:(deadline,deadline),
                            preopen_protected_readiness_nodes=preopen,require_protected_readiness_adoption=lambda *args,**kwargs:None,
                            CoreService=lambda _:journey.contextlib.nullcontext(mock.Mock())).items():
                        stack.enter_context(mock.patch.object(journey,name,replacement))
                    stack.enter_context(mock.patch.object(journey,'_OPERATIONAL_PROBE_PIN',correction_pin))
                    factory=stack.enter_context(mock.patch.object(journey,'OperationalPerformanceProbe',return_value=probe))
                    stack.enter_context(mock.patch.object(journey.time,'monotonic',side_effect=[0,1,2,3,4,65]))
                    if fails:
                        with self.assertRaisesRegex(RuntimeError,'^ORIGINAL_PREOPEN_DIAGNOSIS$'):value.execute_operational(retry_probe=retry_probe)
                        report=journey.read(journey.operational_performance_path())
                        self.assertGreaterEqual(report['offline_sdk_profile_seconds'],0)
                        self.assertEqual(report['error'],'ORIGINAL_PREOPEN_DIAGNOSIS')
                        value.shutdown.assert_called_once_with(False,'S08-OPERATIONAL-EXTENSION')
                        value.resume_activated_monitor.assert_not_called()
                    else:
                        value.execute_operational(retry_probe=retry_probe)
                        timings=factory.call_args.args[2]
                        self.assertGreaterEqual(timings['offline_sdk_profile_seconds'],0)
                        self.assertEqual(timings['native_preopen_and_adoption_seconds'],61)
                        self.assertFalse(timings['cold_start_target_met'])
                        self.assertEqual(timings['artifact_setup_seconds'],1.5)
                        value.resume_activated_monitor.assert_called_once()
                        value.shutdown.assert_called_once_with(True,'S08-OPERATIONAL-EXTENSION')
                        probe.run.assert_called_once()
                        value.until.assert_not_called()
                        value.history.assert_not_called()
                        value.start_recovery_history.assert_not_called()
                    self.assertEqual(events,([] if retry_probe else ['offline-profile','start-clock'])+([] if fails else ['smoke-pass','providers']))
                    stopped.assert_called_once_with(journey.OPERATIONAL_PROBE_STOPPED if retry_probe else journey.OPERATIONAL_STOPPED)
                    if retry_probe:
                        self.assertEqual((root/journey.OPERATIONAL_CLOCK).read_bytes(),original_clock)
                        self.assertEqual(journey.read(root/journey.OPERATIONAL_PROBE_USED),dict(
                            schema='cec-swaps-s08-probe-correction-used-v1',correction_sha256='cd'*32,clock_sha256='ab'*32))
                        with mock.patch.object(journey.time,'monotonic',return_value=70),self.assertRaisesRegex(RuntimeError,'ONE_RETRY'):
                            value.execute_operational(retry_probe=True)

    def test_observer_recopied_expected_bytes_refresh_image_but_changed_bytes_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);path=root/'core/service-view/root/clock.json';path.parent.mkdir(parents=True)
            path.write_bytes(b'original-selected-bytes')
            pins={str(path):journey.sha(path)};images={str(path):journey.observer_file_image(path)}
            old=images[str(path)];replacement=path.with_suffix('.new');replacement.write_bytes(path.read_bytes());replacement.replace(path)
            with mock.patch.object(journey,'ROOT',root):
                events=journey.revalidate_observer_images(pins,images)
                self.assertEqual([e['reason'] for e in events],['EXPECTED_GUEST_MIRROR_RECOPY'])
                self.assertNotEqual(old,images[str(path)])
                self.assertEqual(journey.revalidate_observer_images(pins,images),[])
                path.write_bytes(b'crossed-selected-bytes')
                with self.assertRaisesRegex(RuntimeError,'EXPECTED_BYTES_CHANGED'):
                    journey.revalidate_observer_images(pins,images)

    def test_reopened_nodes_require_current_journal_clock_lease_not_old_activation_height(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);save,selected,roles,clock,helper,primary=self.scaffold(root);save(journey.OPERATIONAL_CLOCK,clock)
            with self.patches(root,selected,primary):
                lease=dict(clock_sha256_hex=journey.sha(root/journey.OPERATIONAL_CLOCK),selection_sha256_hex=journey.sha(root/journey.OPERATIONAL_SELECTION),
                    run_ordinal=5,master_authorization_sha256=journey.OPERATIONAL_MASTER_SHA,predecessor_clock_sha256=journey.OPERATIONAL_INSTALLED_CLOCK_SHA,
                    **journey.operational_checkpoint())
                extension=dict(permit_digest_hex='55'*32,max_handovers=14,max_native_height=5120,monitor_max_height=5119,effect_lease=lease)
                rows=[dict(consensus_ready=True,signing_halted=False,config_hash_hex='config',profile_id_hex='profile',height=4082,
                    financial=dict(operational_extension=copy.deepcopy(extension))) for _ in range(4)]
                permit_run=mock.Mock();permit_run.select_s08_operational_extension.return_value=helper
                value=object.__new__(journey.Journey);value.operational_extension=journey.VerifiedOperationalExtension.from_run(permit_run)
                value.run=type('Run',(),dict(manifest=dict(config_hash_hex='config',profile_id_hex='profile'),
                    s08_operational_environment=lambda self:journey.operational_environment()))()
                value.api=lambda index,operation:rows[index]
                value.require_operational_node_activation()
                rows[3]['financial']['operational_extension']['effect_lease']['clock_sha256_hex']='00'*32
                with self.assertRaisesRegex(RuntimeError,'CURRENT_JOURNAL_CLOCK_LEASES'):value.require_operational_node_activation()
                rows[3]['financial']['operational_extension']['effect_lease']=lease;rows[3]['height']=4080
                with self.assertRaisesRegex(RuntimeError,'CURRENT_JOURNAL_CLOCK_LEASES'):value.require_operational_node_activation()

class OperationalProbeCorrectionTests(unittest.TestCase):
    def test_pinned_sources_evidence_and_fresh_core_used_marker_are_required(self):
        with tempfile.TemporaryDirectory() as directory,journey.contextlib.ExitStack() as stack:
            checkout=Path(directory);root=checkout/'run';root.mkdir()
            def save(name,value):
                path=root/name;path.write_bytes(journey.base.encoded(value));return path
            sources={}
            for name in ('scripts/swaps-s08.py','scripts/test_swaps_s08_release.py'):
                path=checkout/name;path.parent.mkdir(exist_ok=True);path.write_bytes(b'reviewed correction')
                sources[name]=dict(previous_sha256='11'*32,current_sha256=journey.sha(path))
            hashes={journey.OPERATIONAL_SELECTION:'a032b9aff67e1e225abb574bed181ac4412304e6d20640fb0a6d704f2dd00c80',
                    journey.OPERATIONAL_CLOCK:'a0d3ed8af9897f0db330bbf412d53dbf15ef89fb5db27da011b3482dda826588'}
            for name in hashes:save(name,{})
            evidence={}
            for name in (journey.OPERATIONAL_PROBE_STOPPED,journey.OPERATIONAL_STOPPED,journey.OPERATIONAL_ROLES,
                         's08-operational-extension-performance-r8.json','cleanup-1794447098389601065.json',
                         's08-operational-probe-block-check-r8.json','offline-validation.json'):
                data=dict(status='FAIL',error='S08_PERFORMANCE_EMPTY_COMMITTED_BLOCK',blocks=[],stages=[]) if name=='s08-operational-extension-performance-r8.json' else {}
                evidence[name]=journey.sha(save(name,data))
            value=dict(schema='cec-swaps-s08-probe-correction-v1',root=str(root),source_head='895f89deafefa16ef452676d9ea4959a2ab3a2a5',
                selection_sha256=hashes[journey.OPERATIONAL_SELECTION],clock_sha256=hashes[journey.OPERATIONAL_CLOCK],
                new_clock=False,new_claim_proof=False,host_sources=sources,evidence_sha256=evidence)
            path=save(journey.OPERATIONAL_PROBE_CORRECTION,value)
            pin=dict(path=str(path),sha256_hex=journey.sha(path));original_sha=journey.sha
            def sha(path):
                path=Path(path)
                return hashes[path.name] if path.parent==root and path.name in hashes else original_sha(path)
            for name,replacement in dict(ROOT=root,C=checkout,_OPERATIONAL_PROBE_PIN=None,sha=sha,
                    _operational_source_head=lambda:value['source_head']).items():
                stack.enter_context(mock.patch.object(journey,name,replacement))
            self.assertEqual(journey.operational_probe_correction(pin),value)
            self.assertTrue(journey.operational_source_matches('scripts/swaps-s08.py','11'*32))
            self.assertFalse(journey.operational_source_matches('scripts/swaps-s08.py','22'*32))
            with self.assertRaisesRegex(RuntimeError,'CORE_REQUIRES_CORRECTION_PIN'):journey.require_service_selection({})
            with self.assertRaises(FileNotFoundError):journey.require_service_selection(dict(operational_probe_correction=pin))
            used=dict(schema='cec-swaps-s08-probe-correction-used-v1',correction_sha256=pin['sha256_hex'],clock_sha256=value['clock_sha256'])
            save(journey.OPERATIONAL_PROBE_USED,dict(used,clock_sha256='00'*32))
            with self.assertRaisesRegex(RuntimeError,'CONSUMED_SAME_CLOCK'):journey.operational_probe_correction(pin,require_used=True)
            save(journey.OPERATIONAL_PROBE_USED,used)
            manifest=dict(operational_probe_correction=pin,operational_selection_sha256=value['selection_sha256'],
                operational_permit_sha256='33'*32,parent_sha256=value['clock_sha256'],deadline_monotonic_ns=99)
            with mock.patch.object(journey,'_OPERATIONAL_PROBE_PIN',None),mock.patch.object(journey,'operational_selection',return_value=dict(permit=dict(sha256_hex='33'*32))),mock.patch.object(journey,'validate_operational_clock',return_value=(100,99)):
                journey.require_service_selection(manifest)
                self.assertEqual(journey._OPERATIONAL_PROBE_PIN,pin)
            source=checkout/'scripts/swaps-s08.py';source.write_bytes(b'unreviewed')
            with self.assertRaisesRegex(RuntimeError,'ONLY_REVIEWED_HOST_SOURCES'):journey.operational_probe_correction(pin)
            source.write_bytes(b'reviewed correction')
            save('offline-validation.json',dict(changed=True))
            with self.assertRaisesRegex(RuntimeError,'RETAINED_EVIDENCE'):journey.operational_probe_correction(pin)
            save(journey.OPERATIONAL_PROBE_CORRECTION,dict(value,new_clock=True))
            with self.assertRaisesRegex(RuntimeError,'PIN_CHANGED'):journey.operational_source_matches('scripts/swaps-s08.py','11'*32)


class OperationalPerformanceTests(unittest.TestCase):
    def test_actual_process_sample_matches_launcher_string_identity_and_refuses_reuse(self):
        pid=journey.os.getpid()
        ticks=Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()[19]
        record=dict(operator='v000',kind='node',pid=pid,start_ticks=ticks)
        probe=object.__new__(journey.OperationalPerformanceProbe);probe.records=[record]
        row=probe._process_sample()[str(pid)]
        self.assertEqual(row['start_ticks'],ticks)
        self.assertGreater(row['rss_bytes'],0)
        self.assertGreaterEqual(row['cpu_seconds'],0)
        record['start_ticks']=str(int(ticks)+1)
        with self.assertRaisesRegex(RuntimeError,'S08_PERFORMANCE_PID_REUSED'):
            probe._process_sample()

    def probe(self,root,powers=(40,30,20,10),signers=(0,1)):
        records=[dict(operator=f'v{i:03d}',kind=kind,pid=100+i*2+j,start_ticks='7')
                 for i in range(4) for j,kind in enumerate(('node','engine'))]
        # Fixed Comet SimpleValidator/Merkle vectors. Signatures are shape-only
        # public test bytes: this observer does not verify their cryptography.
        validator_hash={(40,30,20,10):'F70CBA2136AD37DF2387A7E221AAA76862DE4979503647AFC04B05B9349F5C01',
                        (5,3,3,1):'1F454F105881F7EADD8920841350AF2E842A8CC198B6C6353DBDD4018CFDB7D2'}[powers]
        validators=[]
        for index,power in enumerate(powers,1):
            key=bytes([index])*32
            validators.append(dict(address=journey.base.hashlib.sha256(key).digest()[:20].hex().upper(),
                pub_key=dict(type='tendermint/PubKeyEd25519',value=journey.base64.b64encode(key).decode()),
                voting_power=str(power)))
        signatures=[dict(block_id_flag=2,validator_address=row['address'],
                        signature=journey.base64.b64encode(bytes([index+1])*64).decode()) if index in signers
                    else dict(block_id_flag=1,validator_address='',signature=None)
                    for index,row in enumerate(validators)]
        class Probe(journey.OperationalPerformanceProbe):
            heights=iter((4064,4065,4069,4074))
            def _process_sample(self):
                return {str(row['pid']):dict(operator=row['operator'],kind=row['kind'],cpu_seconds=1,rss_bytes=4096,rss_high_water_bytes=8192,
                    rchar=100,wchar=20,read_bytes=10,write_bytes=5) for row in self.records}
            def _health(self):
                height=next(self.heights);return [dict(height=height) for _ in range(4)]
            def _rpc(self,index,method,height):
                from datetime import datetime,timezone
                header=dict(height=str(height),time=datetime.fromtimestamp((height-4064)*12,timezone.utc).isoformat(),
                            validators_hash=validator_hash)
                block_id=dict(hash=f'{height:064x}')
                if method=='block':value=dict(block_id=block_id,block=dict(header=header,data=dict(txs=None)))
                elif method=='validators':value=dict(block_height=str(height),count='4',total='4',validators=copy.deepcopy(validators))
                elif method=='commit':value=dict(signed_header=dict(header=header,commit=dict(height=str(height),block_id=block_id,
                    signatures=copy.deepcopy(signatures))))
                else:raise AssertionError('unexpected probe RPC: '+method)
                return value,'aa'*32
        run=type('Run',(),dict(check_process=lambda self,r:True))()
        value=type('Journey',(),dict(run=run,capture=type('Capture',(),dict(deadline_ns=journey.time.monotonic_ns()+7000*10**9))()))()
        return Probe(value,records,dict(native_preopen_and_adoption_seconds=4,fresh_profile_handoff_seconds=2,
            offline_sdk_profile_seconds=3,artifact_setup_seconds=5))

    def test_two_signatures_with_seventy_percent_power_pass_and_reuse_bound_vector(self):
        probe=self.probe(Path('.'));original=probe._rpc;calls=[]
        def rpc(index,method,height):
            calls.append((index,method,height));return original(index,method,height)
        probe._rpc=rpc
        self.assertEqual(probe._committed(4065)['height'],4065)
        self.assertEqual(probe._committed(4066)['height'],4066)
        self.assertEqual([call for call in calls if call[1]=='validators'],[(0,'validators',4065)])
        signatures=original(0,'commit',4065)[0]['signed_header']['commit']['signatures']
        self.assertEqual(sum(row['block_id_flag']==2 for row in signatures),2)

    def test_insufficient_and_exactly_two_thirds_signed_power_refuse(self):
        for powers,signers in (((40,30,20,10),(0,2)),((5,3,3,1),(0,1))):
            with self.subTest(powers=powers),self.assertRaisesRegex(RuntimeError,'COMMIT_VOTING_POWER'):
                self.probe(Path('.'),powers,signers)._committed(4065)

    def test_duplicate_signer_and_tampered_validator_vector_refuse(self):
        for change,code in (('duplicate-signer','UNIQUE_CURRENT_SIGNER'),
                            ('tampered-power','AUTHENTICATED_VALIDATOR_SET')):
            probe=self.probe(Path('.'));original=probe._rpc
            def rpc(index,method,height):
                value,digest=original(index,method,height)
                if index==0:
                    if change=='duplicate-signer' and method=='commit':
                        signatures=value['signed_header']['commit']['signatures']
                        signatures[1]['validator_address']=signatures[0]['validator_address']
                    elif change=='tampered-power' and method=='validators':
                        value['validators'][0]['voting_power']='41'
                return value,digest
            probe._rpc=rpc
            with self.subTest(change=change),self.assertRaisesRegex(RuntimeError,code):probe._committed(4065)

    def test_one_five_and_ten_commits_pass_in_order_without_restarting(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)),mock.patch.object(journey.time,'sleep'),mock.patch('builtins.print'):
            root=Path(directory);probe=self.probe(root);report=probe.run()
            self.assertEqual(report['status'],'PASS')
            self.assertEqual([row['height'] for row in report['blocks']],list(range(4065,4075)))
            self.assertEqual([row['committed_blocks'] for row in report['stages']],[1,5,10])
            self.assertEqual(report['observed_commit_intervals_seconds'],[12]*9)
            self.assertIn('NOT_INDEPENDENT_SIGNATURE_VERIFICATION',report['commit_evidence'])
            self.assertEqual(len(report['process_metrics']),8)
            self.assertEqual(report['cold_process_metrics_since_spawn']['100']['rss_high_water_bytes'],8192)
            self.assertEqual(report['cold_process_metrics_since_spawn']['100']['rchar'],100)
            self.assertEqual(report['process_metrics']['100']['rchar'],0)
            self.assertEqual(report['native_preopen_and_adoption_seconds'],4)
            for row in report['stages']:
                self.assertEqual(journey.read(root/f"s08-operational-extension-performance-r8-block-{row['committed_blocks']}.json"),row)

    def test_each_stage_refuses_its_deadline_without_claiming_later_success(self):
        for target,observations,passed in ((1,[(0,4064),(37,4065)],[]),
                (5,[(0,4064),(12,4065),(91,4069)],[1]),
                (10,[(0,4064),(12,4065),(60,4069),(181,4074)],[1,5])):
            with self.subTest(target=target),tempfile.TemporaryDirectory() as directory,                    mock.patch.object(journey,'ROOT',Path(directory)),mock.patch.object(journey.time,'sleep'),mock.patch('builtins.print'):
                root=Path(directory);probe=self.probe(root);now=[0];steps=iter(observations)
                def health():
                    now[0],height=next(steps);return [dict(height=height) for _ in range(4)]
                probe._health=health
                with mock.patch.object(journey.time,'monotonic',side_effect=lambda:now[0]):
                    with self.assertRaisesRegex(RuntimeError,'GATE_BEFORE_CLAIM'):probe.run()
                report=journey.read(root/'s08-operational-extension-performance-r8.json')
                self.assertEqual(report['error'],f'S08_PERFORMANCE_{target}_BLOCKS_DEADLINE')
                self.assertEqual([row['committed_blocks'] for row in report['stages']],passed)
                self.assertFalse((root/f's08-operational-extension-performance-r8-block-{target}.json').exists())

    def test_actual_commit_projection_refuses_nonempty_crossed_and_missing_quorum(self):
        with tempfile.TemporaryDirectory() as directory:
            for change in ('nonempty','crossed','missing-quorum'):
                probe=self.probe(Path(directory));original=probe._rpc
                def rpc(index,method,height):
                    value,digest=original(index,method,height)
                    if index==3:
                        if change=='nonempty' and method=='block':value['block']['data']['txs']=['unexpected']
                        elif change=='crossed':
                            if method=='block':value['block_id']['hash']='ff'*32
                            elif method=='commit':value['signed_header']['commit']['block_id']['hash']='ff'*32
                        elif change=='missing-quorum' and method=='commit':value['signed_header']['commit']['signatures']=[]
                    return value,digest
                probe._rpc=rpc
                with self.subTest(change=change),self.assertRaisesRegex(RuntimeError,'PERFORMANCE_'):
                    probe._committed(4065)

    def test_failed_observation_cannot_pass_claim_gate(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
            probe=self.probe(Path(directory))
            probe._health=lambda:(_ for _ in ()).throw(RuntimeError('RPC_UNAVAILABLE'))
            with self.assertRaisesRegex(RuntimeError,'GATE_BEFORE_CLAIM'):probe.run()
            report=journey.read(Path(directory)/'s08-operational-extension-performance-r8.json')
            self.assertEqual(report['status'],'FAIL');self.assertEqual(report['error'],'RPC_UNAVAILABLE')

class OperationalJournalImagesTests(unittest.TestCase):
    def fixture(self,root):
        def save(name,value):
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(value if isinstance(value,bytes) else journey.base.encoded(value));path.chmod(0o600)
            return path
        for name in journey.OPERATIONAL_JOURNALS:save(name,b'private test journal')
        images={name:journey.operational_journal_image(root/name) for name in journey.OPERATIONAL_JOURNALS}
        receipt=dict(journal_file_images=images,immutable_files_sha256={},store_metadata_sha256={})
        return save,receipt

    def test_exact_four_images_and_every_image_field_are_required(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
            _,receipt=self.fixture(Path(directory));journey.validate_operational_journal_images(receipt)
            first=journey.OPERATIONAL_JOURNALS[0]
            for change in ('missing','extra','crossed',*journey.JOURNAL_IMAGE_FIELDS):
                bad=copy.deepcopy(receipt)
                if change=='missing':bad['journal_file_images'].pop(first)
                elif change=='extra':bad['journal_file_images']['extra.bin']=bad['journal_file_images'][first]
                elif change=='crossed':bad['journal_file_images'][first]=bad['journal_file_images'][journey.OPERATIONAL_JOURNALS[1]]
                else:bad['journal_file_images'][first][change]+=1
                with self.subTest(change=change),self.assertRaises(RuntimeError):journey.validate_operational_journal_images(bad)

    def test_journals_and_resolved_aliases_are_forbidden_in_both_hash_maps(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
            root=Path(directory);_,receipt=self.fixture(root);first=journey.OPERATIONAL_JOURNALS[0]
            alias=root/'alias';alias.symlink_to(root/first)
            for map_name in ('immutable_files_sha256','store_metadata_sha256'):
                for name in (first,str(root/first),first.replace('/identity/','/identity/./'),'alias'):
                    bad=copy.deepcopy(receipt);bad[map_name][name]='claimed hash'
                    with self.subTest(map=map_name,name=name),mock.patch.object(journey,'sha',side_effect=AssertionError('journal hashing attempted')):
                        with self.assertRaisesRegex(RuntimeError,'JOURNAL_MUST_NOT_BE_HASHED'):journey.validate_operational_journal_images(bad)

    def test_private_canonical_single_link_file_is_required(self):
        for change in ('symlink','hardlink','permissions','owner'):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
                root=Path(directory);_,receipt=self.fixture(root);path=root/journey.OPERATIONAL_JOURNALS[0]
                if change=='symlink':
                    moved=path.with_name('moved');path.rename(moved);path.symlink_to(moved)
                elif change=='hardlink':journey.os.link(path,path.with_name('alias'))
                elif change=='permissions':path.chmod(0o644)
                else:
                    actual=path.lstat()
                    bad=type('Stat',(),dict(st_mode=actual.st_mode,st_uid=actual.st_uid+1,st_nlink=1))()
                    with mock.patch.object(Path,'lstat',return_value=bad),self.assertRaises(RuntimeError):journey.operational_journal_image(path)
                    continue
                with self.assertRaises(RuntimeError):journey.validate_operational_journal_images(receipt)

    def test_same_bytes_replacement_still_changes_journal_identity(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
            root=Path(directory);_,receipt=self.fixture(root);path=root/journey.OPERATIONAL_JOURNALS[0]
            replacement=path.with_name('replacement');replacement.write_bytes(b'private test journal');replacement.chmod(0o600);replacement.replace(path)
            with self.assertRaisesRegex(RuntimeError,'JOURNAL_FILE_IMAGE_CHANGED'):journey.validate_operational_journal_images(receipt)

    def test_actual_stopped_validator_hashes_small_metadata_and_never_journals(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
            root=Path(directory);save,receipt=self.fixture(root)
            for name in (journey.PREVIOUS_HANDOVER_USED,journey.PROTECTED_HANDOVER_TIME_PIN,journey.PROTECTED_HANDOVER_TIME_QUERY,
                         journey.OPERATIONAL_BASE_PIN,journey.OPERATIONAL_BASE_QUERY,'small.json','native/meta','native/processes.json'):
                save(name,b'retained test metadata')
            save(journey.OPERATIONAL_DECISION,dict(stopped_reconciliation_sha256='aa'*32,
                consumed_handover_marker_sha256=journey.sha(root/journey.PREVIOUS_HANDOVER_USED),
                consumed_handover_pin_sha256=journey.sha(root/journey.PROTECTED_HANDOVER_TIME_PIN),
                original_query_sha256=journey.sha(root/journey.PROTECTED_HANDOVER_TIME_QUERY)))
            cleanup=save('cleanup-test.json',dict(owned_children=[],native_stop_complete=True,cleanup_overrun_seconds=0))
            receipt.update(schema='cec-swaps-s08-operational-extension-stopped-state-v1',status='PASS',scope='STOPPED_INVENTORY_ONLY',
                owner_decision_sha256=journey.OPERATIONAL_OWNER_SHA,anchor_reconciliation_sha256='aa'*32,
                retained_files_unchanged=True,owner_endpoints_absent=True,native_records=4,absent_owned_pids=[],closed_ports=[],
                process_records_sha256=journey.sha(root/'native/processes.json'),cleanup_file=cleanup.name,cleanup_sha256=journey.sha(cleanup),
                checkpoint_height=4081,checkpoint_block_hash_hex='a1'*32,checkpoint_state_hash_hex='b2'*32)
            receipt['immutable_files_sha256']['small.json']=journey.sha(root/'small.json')
            receipt['store_metadata_sha256']['native/meta']=journey.sha(root/'native/meta')
            save(journey.OPERATIONAL_STOPPED,receipt);hashed=[];actual_sha=journey.sha
            def hash_metadata(path):
                self.assertNotIn(Path(path),{root/name for name in journey.OPERATIONAL_JOURNALS})
                hashed.append(Path(path));return actual_sha(path)
            with mock.patch.object(journey,'sha',side_effect=hash_metadata),mock.patch.object(journey,'unit3_stopped',return_value=dict(
                    absent_pids=[],native_records=4,closed_ports=[])),mock.patch.object(journey,'OPERATIONAL_BASE_PIN_SHA',actual_sha(root/journey.OPERATIONAL_BASE_PIN)),\
                    mock.patch.object(journey,'OPERATIONAL_BASE_QUERY_SHA',actual_sha(root/journey.OPERATIONAL_BASE_QUERY)):
                result=journey.operational_stopped()
            self.assertEqual(result['native_records'],4)
            self.assertIn(root/'small.json',hashed);self.assertIn(root/'native/meta',hashed)
            self.assertIn(root/journey.OPERATIONAL_STOPPED,hashed)
            for map_name in ('immutable_files_sha256','store_metadata_sha256'):
                bad=copy.deepcopy(receipt);bad[map_name][journey.OPERATIONAL_JOURNALS[0]]='untrusted hash'
                save(journey.OPERATIONAL_STOPPED,bad)
                with mock.patch.object(journey,'sha',side_effect=AssertionError('hash reached before journal rejection')),\
                        mock.patch.object(journey,'unit3_stopped',side_effect=AssertionError('late image validation')):
                    with self.assertRaisesRegex(RuntimeError,'JOURNAL_MUST_NOT_BE_HASHED'):journey.operational_stopped()


class FurtherOperationalClockTests(unittest.TestCase):
    def test_finite_slots_and_current_clock_keep_installed_parent(self):
        saved={name:value for name,value in vars(journey).items() if name.startswith('OPERATIONAL_')}
        try:
            for ordinal in (6,10):
                for name,value in saved.items():setattr(journey,name,value)
                with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
                    root=Path(directory);journey.select_further_operational_run(ordinal)
                    self.assertEqual(journey.OPERATIONAL_CLOCK,f's08-operational-extension-started-r{ordinal+3}.json')
                    self.assertEqual(journey.operational_environment()[journey.OPERATIONAL_ENVS[1]],str(root/journey.OPERATIONAL_SELECTION))
                    self.assertFalse((root/journey.OPERATIONAL_CLOCK).exists())
                    selected=dict(owner_decision_sha256=journey.OPERATIONAL_OWNER_SHA,permit=dict(sha256_hex=journey.OPERATIONAL_PERMIT_SHA))
                    (root/journey.OPERATIONAL_SELECTION).write_text(json.dumps(selected))
                    checkpoint=dict(checkpoint_height=4129,checkpoint_block_hash_hex='37990b65490315c0b8638646b82f87251ec44b910b5a02c60f55cf1858c9f935',checkpoint_state_hash_hex='972534af0a290f4dc398dc133098faf4bf3e7dac8a8c1f6dbf5a5d7c05b3ccc7')
                    (root/journey.OPERATIONAL_STOPPED).write_text(json.dumps(checkpoint))
                    (root/journey.OPERATIONAL_TIME_OWNER).write_text(json.dumps(dict(prior_clock_sha256=journey.OPERATIONAL_RUN5_CLOCK_SHA)))
                    clock=dict(schema='cec-swaps-s08-operational-extension-clock-v7',root=str(root),
                        owner_decision_sha256=journey.OPERATIONAL_OWNER_SHA,selection_sha256=journey.sha(root/journey.OPERATIONAL_SELECTION),
                        permit_sha256=journey.OPERATIONAL_PERMIT_SHA,boot_id='test-boot',started_monotonic_ns=10**9,
                        action_deadline_monotonic_ns=10201*10**9,deadline_monotonic_ns=10801*10**9,
                        start_unix=1,action_deadline_unix=10201,deadline_unix=10801,budget_seconds=10800,cleanup_reserve_seconds=600,
                        time_owner_decision_sha256='ef'*32,master_authorization_sha256=journey.OPERATIONAL_FURTHER_MASTER_SHA,
                        run_ordinal=ordinal,predecessor_clock_sha256=journey.OPERATIONAL_RUN5_CLOCK_SHA,**checkpoint)
                    with mock.patch.object(journey,'operational_selection',return_value=selected),mock.patch.object(journey,'operational_time_owner',return_value='ef'*32):
                        self.assertEqual(journey.validate_operational_clock(clock,now=2*10**9,unix=2,boot='test-boot'),(10801*10**9,10201*10**9))
                        for field,bad_value in (('schema','cec-swaps-s08-operational-extension-clock-v6'),('run_ordinal',ordinal+1),
                                ('master_authorization_sha256','00'*32),('predecessor_clock_sha256','11'*32),('action_deadline_unix',10202)):
                            with self.subTest(ordinal=ordinal,field=field),self.assertRaisesRegex(RuntimeError,'CURRENT_FINITE_CLOCK'):
                                journey.validate_operational_clock(dict(clock,**{field:bad_value}),now=2*10**9,unix=2,boot='test-boot')
                        with self.assertRaisesRegex(RuntimeError,'CURRENT_FINITE_CLOCK'):
                            journey.validate_operational_clock(clock,now=10201*10**9,unix=10201,boot='test-boot')
                    for other in (5,11,True,'6',7 if ordinal==6 else 6):
                        with self.subTest(other=other),self.assertRaisesRegex(RuntimeError,'EXACT_SLOT'):
                            journey.select_further_operational_run(other)
        finally:
            for name,value in saved.items():setattr(journey,name,value)


class OperationalTailOnlyTests(unittest.TestCase):
    def test_sdk_correction_preserves_original_transfer_cutoff_and_refuses_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);request=root/'request.json';parent_file=root/'parent.json'
            request.write_bytes(journey.base.encoded(dict(label='native-onward',owner=1)))
            folder=root/'capture';folder.mkdir();(folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS')
            now=journey.time.monotonic_ns();parent=now+30*10**9
            parent_file.write_bytes(journey.base.encoded(dict(deadline_monotonic_ns=parent)))
            capture=mock.Mock(deadline_ns=now+120*10**9);capture.call.return_value=folder
            capture.retained_native_ready_parent.return_value=None
            with mock.patch.multiple(journey,ROOT=root,OPERATIONAL_TAIL_ONLY=True,OPERATIONAL_RUN_ORDINAL=10,_TAIL_SDK_PIN={'selected':True}),\
                    mock.patch.object(journey,'operational_selected',return_value=False),\
                    mock.patch.object(journey,'tail_sdk_correction',return_value={'phase_parent':{'path':str(parent_file)}}):
                journey.phase(capture,{'wallet_test':{'path':'/corrected/sdk'}},'transfer',native_ready=lambda:None,
                    completed_without_ready=True,CEC_SWAPS_S08_REQUEST=str(request))
                self.assertEqual(capture.call.call_args.args[0],'s08-transfer-native-onward-tail-r13-sdk-corrected')
                self.assertEqual(capture.call.call_args.kwargs['native_ready_deadline_ns'],parent)
                self.assertEqual(int(capture.call.call_args.args[2]['CEC_NAM_PHASE_DEADLINE_NS']),parent)
                capture.reset_mock()
                parent_file.write_bytes(journey.base.encoded(dict(deadline_monotonic_ns=now-1)))
                with self.assertRaisesRegex(RuntimeError,'ORIGINAL_PHASE_PARENT_EXPIRED'):
                    journey.phase(capture,{'wallet_test':{'path':'/corrected/sdk'}},'transfer',native_ready=lambda:None,
                        completed_without_ready=True,CEC_SWAPS_S08_REQUEST=str(request))
                capture.call.assert_not_called()

    def test_tail_helper_refuses_old_bounds_or_crossed_immediate_parent(self):
        helper=dict(schema='cec-swaps-s08-operational-extension-verified-v1',
            status='VERIFIED_OPERATIONAL_EXTENSION_DATA',permit_file_sha256=journey.OPERATIONAL_TAIL_PERMIT_SHA,
            permit_digest_hex=journey.OPERATIONAL_TAIL_PERMIT_DIGEST,native_directory=str(journey.ROOT/'native'),
            anchor_height=4961,base_permit_sha256=journey.OPERATIONAL_BASE_PERMIT_SHA,
            base_permit_digest_hex=journey.OPERATIONAL_BASE_PERMIT_DIGEST,
            immediate_parent_permit_sha256=journey.OPERATIONAL_RUN5_PERMIT_SHA,
            immediate_parent_permit_digest_hex=journey.OPERATIONAL_RUN5_PERMIT_DIGEST,
            max_handovers=14,max_native_height=6144,monitor_max_height=6143,
            clock_started=False,writer_opened=False,financial_authority=False)
        selected=dict(permit=dict(sha256_hex=journey.OPERATIONAL_TAIL_PERMIT_SHA))
        with mock.patch.multiple(journey,OPERATIONAL_TAIL_ONLY=True,
             OPERATIONAL_PERMIT_SHA=journey.OPERATIONAL_TAIL_PERMIT_SHA,
             OPERATIONAL_PERMIT_DIGEST=journey.OPERATIONAL_TAIL_PERMIT_DIGEST):
            journey.require_operational_verified_data(helper,selected)
            for key,value in (('max_native_height',5120),('monitor_max_height',5119),
                              ('immediate_parent_permit_sha256',journey.OPERATIONAL_BASE_PERMIT_SHA)):
                with self.subTest(key=key),self.assertRaises(RuntimeError):
                    journey.require_operational_verified_data(dict(helper,**{key:value}),selected)

    def test_completed_claim_pins_import_only_original_onward_approval_and_refuse_claim_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            def save(name,value):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(value if isinstance(value,bytes) else journey.base.encoded(value))
                return dict(path=str(path),sha256_hex=journey.sha(path))
            tx='11'*32;candidate='22'*32;proof='33'*32
            save(journey.PROTECTED_HANDOVER_TIME_STARTUP_SELECTION,dict(context=dict(candidate_identity=dict(
                transaction_id_hex=tx,candidate_sha256=candidate,proof_sha256=proof))))
            pins=dict(monitor=save('monitor-completion.json',dict(status='PASS',same_original_continue=True,
                operational_original_continue=True,no_new_proof_recovery=True,initial_monitor_admission_repeated=False,
                controller_injected_preimage=False,original_command_id=journey.C1_COMMAND,transaction_id_hex=tx)),
                financial=save('results/native-claim-financial.json',dict(command_id=journey.C1_COMMAND,
                    native_command=journey.C1_NATIVE_COMMAND,trade_id=journey.C1_TRADE,branch=2,fee=1,
                    transaction=tx,candidate_sha256=candidate,proof_sha256=proof)),
                query=save('s08-operational-extension-query-r11.json',dict(transaction_id_hex=tx,
                    native_command_hex=journey.C1_NATIVE_COMMAND,original_command_id=journey.C1_COMMAND)),
                used=save('restored/bob/swap-s08-operational-extension.used',journey.OPERATIONAL_BASE_PIN_SHA.encode()))
            approval=dict(command='44'*16,local_request_id='55'*16,request_sha256='66'*32)
            pins['onward_approval']=save('core/service-view/root/requests/native-onward-approval.json',approval)
            pins['onward_approval']['path']=str(root/'requests/native-onward-approval.json')
            save('tail-time-owner.json',dict(completion_stage='PAYOUT_ONWARD_ONLY',completed_claim=pins))
            save('requests/native-onward.json',dict(label='native-onward'))
            with mock.patch.multiple(journey,ROOT=root,OPERATIONAL_TAIL_ONLY=True,
                 OPERATIONAL_TIME_OWNER='tail-time-owner.json',OPERATIONAL_RUN_ORDINAL=9):
                before=(root/'restored/bob/swap-s08-operational-extension.used').read_bytes()
                journey.completed_operational_claim(import_approval=True)
                self.assertEqual(journey.read(root/'requests/native-onward-approval.json'),approval)
                self.assertEqual((root/'restored/bob/swap-s08-operational-extension.used').read_bytes(),before)
                env={**journey.operational_environment(),'CEC_SWAPS_S08_PHASE':'operational-extension-continue'}
                with mock.patch.object(journey,'operational_selection',return_value={}):
                    with self.assertRaisesRegex(RuntimeError,'EXPLICIT_ONLY_CURRENT_ENV'):
                        journey.require_operational_env(env)
                # A request without its original approval may not mint a Quote.
                del pins['onward_approval'];(root/'requests/native-onward-approval.json').unlink()
                (root/'core/service-view/root/requests/native-onward-approval.json').unlink()
                save('tail-time-owner.json',dict(completion_stage='PAYOUT_ONWARD_ONLY',completed_claim=pins))
                with self.assertRaisesRegex(RuntimeError,'REQUEST_WITHOUT_APPROVAL_QUERY_REQUIRED'):
                    journey.completed_operational_claim()

    def test_tail_capture_uses_only_new_slot_parent_and_observation_needs_none(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);request=root/'request.json';request.write_bytes(journey.base.encoded(dict(label='native-onward',owner=1)))
            folder=root/'new-capture';folder.mkdir();(folder/'stdout').write_bytes(b'1 passed; 0 failed; 0 ignored SWAPS_S08_PHASE_PASS')
            clock=journey.time.monotonic_ns();deadline=clock+60*10**9;parent=clock+30*10**9
            capture=mock.Mock(deadline_ns=deadline);capture.call.return_value=folder
            capture.retained_native_ready_parent.return_value=parent
            roles=dict(wallet_test=dict(path='/unused/component'))
            with mock.patch.multiple(journey,ROOT=root,OPERATIONAL_TAIL_ONLY=True,OPERATIONAL_RUN_ORDINAL=9),\
                    mock.patch.object(journey,'operational_selected',return_value=False):
                journey.phase(capture,roles,'transfer',native_ready=lambda:None,completed_without_ready=True,
                    CEC_SWAPS_S08_REQUEST=str(request))
                capture.retained_native_ready_parent.assert_called_once_with('s08-transfer-native-onward-tail-r12')
                self.assertEqual(capture.call.call_args.args[0],'s08-transfer-native-onward-tail-r12')
                self.assertEqual(capture.call.call_args.kwargs['native_ready_deadline_ns'],parent)
                self.assertTrue(capture.call.call_args.kwargs['completed_without_ready'])
                capture.reset_mock();capture.call.return_value=folder
                journey.phase(capture,roles,'command',CEC_SWAPS_S08_REQUEST=str(request))
                capture.retained_native_ready_parent.assert_not_called()
                self.assertEqual(capture.call.call_args.args[0],'s08-command-native-onward-tail-r12')
                self.assertIsNone(capture.call.call_args.kwargs['native_ready_deadline_ns'])
                self.assertEqual(journey.read(request),dict(label='native-onward',owner=1))

    def test_tail_saved_approval_allows_completed_without_ready_only_for_exact_transfer(self):
        class Captured(Exception):pass
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'requests').mkdir();calls=[]
            def step(*args,**kwargs):calls.append((args,kwargs));raise Captured()
            runner=type('Tail',(),dict(step=staticmethod(step)))()
            with mock.patch.multiple(journey,ROOT=root,OPERATIONAL_TAIL_ONLY=True):
                for saved in (False,True):
                    if saved:(root/'requests/native-onward-approval.json').write_bytes(b'{}')
                    with self.assertRaises(Captured):journey.Journey.transfer(runner,'ab'*32)
                    self.assertEqual(calls[-1][0],('transfer',))
                    self.assertEqual(calls[-1][1]['completed_without_ready'],saved)
                    self.assertTrue(calls[-1][1]['release'])
                request=journey.read(root/'requests/native-onward.json')
                self.assertEqual((request['label'],request['amount'],request['fee']),('native-onward',39,1))

    def test_partial_payout_completes_only_original_cut_audit_without_claim_step(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);name='s08-native-payout-reopened-owner-1-snapshot.json'
            row=dict(height=4510,state_hash='a'*64,notes=[])
            (root/name).write_bytes(journey.base.encoded(row));original=(root/name).read_bytes();calls=[]
            def step(phase,target,**env):
                self.assertEqual((phase,target),('snapshot',4510));calls.append((phase,target,env))
                self.assertEqual(env,dict(CEC_SWAPS_S08_OWNER='1',CEC_SWAPS_S08_LABEL='native-payout'))
                (root/'results').mkdir(exist_ok=True)
                (root/'results/state-native-payout-1.json').write_bytes(journey.base.encoded(dict(
                    height=4510,disk_reopened=True,trade_closure_audited=True,native_context=dict(network='original'))))
            runner=type('Tail',(),{})();runner.step=step
            runner.height=lambda:self.fail('partial observation chose a newer cut')
            with mock.patch.multiple(journey,ROOT=root,OPERATIONAL_TAIL_ONLY=True):
                rows=journey.Journey.snapshot(runner,'native-payout',(1,))
                self.assertEqual(rows,[row]);self.assertEqual(len(calls),1)
                self.assertEqual((root/name).read_bytes(),original)
                with self.assertRaisesRegex(RuntimeError,'SELECTED_CUT'):
                    journey.Journey.snapshot(runner,'native-payout',(1,),height=4511)


class OriginalTransferStartupCorrectionTests(unittest.TestCase):
    def test_r14_preopen_reserves_original_tail_and_historical_default(self):
        second=10**9
        with mock.patch.multiple(journey,OPERATIONAL_RUN_ORDINAL=11,OPERATIONAL_TAIL_ONLY=True):
            self.assertEqual(journey.protected_handover_preopen_deadlines(6600*second,2*second,tail_seconds=3600),
                             (1802*second,3000*second))
            with self.assertRaisesRegex(RuntimeError,'FULL_PHASE'):
                journey.protected_handover_preopen_deadlines(6600*second,2*second)
            with self.assertRaisesRegex(RuntimeError,'FULL_PHASE'):
                journey.protected_handover_preopen_deadlines(6600*second,2700*second,tail_seconds=3600)
        with mock.patch.multiple(journey,OPERATIONAL_RUN_ORDINAL=10,OPERATIONAL_TAIL_ONLY=True):
            with self.assertRaisesRegex(RuntimeError,'SELECTED_TAIL'):
                journey.protected_handover_preopen_deadlines(6600*second,2*second,tail_seconds=3600)

    def test_same_clock_correction_refuses_used_clock_crossing_and_compiled_delta(self):
        with tempfile.TemporaryDirectory() as directory:
            c=Path(directory);root=c/'retained';root.mkdir()
            def save(path,value):
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(value if isinstance(value,bytes) else journey.base.encoded(value))
                return dict(path=str(path),sha256_hex=journey.sha(path))
            sources={}
            for name in ('scripts/swaps-s08.py','scripts/test_swaps_s08_release.py'):
                pin=save(c/name,b'corrected host source')
                sources[name]=dict(previous_sha256=journey.base.hashlib.sha256(b'old host source').hexdigest(),current_sha256=pin['sha256_hex'])
            clock=save(root/'clock.json',dict(selection_sha256='',started_monotonic_ns=100,
                action_deadline_monotonic_ns=6700,deadline_monotonic_ns=7300))
            roles=save(root/'roles.json',{})
            processes=save(root/'native/processes.json',[])
            stopped=save(root/'stopped.json',dict(process_records_sha256=processes['sha256_hex'],native_records=428))
            selection=save(root/'selection.json',dict(source_head='ab'*20,roles=roles,stopped_reconciliation_sha256=stopped['sha256_hex']))
            clock=save(root/'clock.json',dict(selection_sha256=selection['sha256_hex'],started_monotonic_ns=100,
                action_deadline_monotonic_ns=6700,deadline_monotonic_ns=7300))
            evidence=dict(clock=clock,roles=roles,stopped=stopped,selection=selection,
                profile=save(root/'s08-original-transfer-offline-profile-r14.json',{}),
                offline_validation=save(root/'offline-validation.json',{}),
                started=save(root/'s08-original-transfer-started-r14.json',dict(clock_sha256=clock['sha256_hex'],selection_sha256=selection['sha256_hex'],remaining_additional_runs=0)),
                cleanup=save(root/'cleanup-1794495454795313075.json',dict(success=False,scope='S08-OPERATIONAL-EXTENSION',native_stop_complete=True,
                    cleanup_overrun_seconds=0,original_parent_deadline_ns=7300,cleanup_finished_monotonic_ns=102,
                    owned_children=[dict(pid=2147483647,label='s08-validate-profile',actual_exit=0,actual_signal=None)])),
                native_stop=save(root/'captures/s08-native-stop-59/lifecycle.json',dict(operation='stop',success=True,same_validated_run=True,
                    result=dict(status='STOPPED',history_preserved=True,process_records=428))),
                stderr=save(c/'.local/CEC-SWAPS/S08/build/c2r/operational-extension/original-transfer-r14/run.stderr',
                    b'protected_handover_preopen_deadlines(self.capture.deadline_ns)\nRuntimeError: S08_HANDOVER_PREOPEN_FULL_PHASE_AND_POST_NODE_RESERVE\n'))
            pin=save(root/journey.TRANSFER_STARTUP_CORRECTION,dict(schema='cec-swaps-s08-original-transfer-startup-correction-v1',
                root=str(root),source_head='ab'*20,host_sources=sources,evidence=evidence))
            def git(args,**kwargs):
                return b'old host source' if args[1]=='show' else 'scripts/swaps-s08.py\nscripts/test_swaps_s08_release.py\n'
            with mock.patch.multiple(journey,C=c,ROOT=root,OPERATIONAL_RUN_ORDINAL=11,OPERATIONAL_TAIL_ONLY=True,
                    OPERATIONAL_CLOCK='clock.json',OPERATIONAL_SELECTION='selection.json',OPERATIONAL_ROLES='roles.json',
                    OPERATIONAL_STOPPED='stopped.json',TRANSFER_STARTUP_CLOCK_SHA=clock['sha256_hex'],
                    _TRANSFER_STARTUP_PIN=None,_TAIL_SDK_PIN=None,_OPERATIONAL_PROBE_PIN=None),mock.patch.object(
                    journey,'_operational_source_head',return_value='ab'*20),mock.patch.object(journey.subprocess,'check_output',side_effect=git):
                original=(root/'clock.json').read_bytes();selected=(root/'selection.json').read_bytes()
                journey.original_transfer_startup_correction(pin)
                self.assertEqual((root/'clock.json').read_bytes(),original)
                self.assertEqual((root/'selection.json').read_bytes(),selected)
                save(root/journey.TRANSFER_STARTUP_USED,{})
                with self.assertRaisesRegex(RuntimeError,'CORRECTION_ONCE'):journey.original_transfer_startup_correction(pin)
                with mock.patch.object(journey.subprocess,'check_output',side_effect=lambda args,**kwargs:
                        b'old host source' if args[1]=='show' else 'crates/cec-wallet/src/pndr_send.rs\n'):
                    with self.assertRaisesRegex(RuntimeError,'NO_COMPILED_SOURCE_CHANGE'):journey.original_transfer_startup_correction(pin)
                save(root/'clock.json',dict(new_clock=True))
                with self.assertRaisesRegex(RuntimeError,'PIN_CHANGED'):journey.original_transfer_startup_correction(pin)


class OriginalTransferClockTests(unittest.TestCase):
    def test_separate_transfer_slot_keeps_exact_budget_and_predecessor(self):
        saved={name:value for name,value in vars(journey).items() if name.startswith('OPERATIONAL_')}
        try:
            with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
                root=Path(directory);journey.select_further_operational_run(11);journey.select_operational_tail()
                self.assertEqual(journey.OPERATIONAL_TIME_OWNER,journey.OPERATIONAL_TRANSFER_MASTER)
                self.assertEqual(journey.operational_selected_bounds(),(6144,6143))
                selected=dict(owner_decision_sha256=journey.OPERATIONAL_OWNER_SHA,
                    permit=dict(sha256_hex=journey.OPERATIONAL_TAIL_PERMIT_SHA))
                (root/journey.OPERATIONAL_SELECTION).write_text(json.dumps(selected))
                checkpoint=dict(checkpoint_height=5000,checkpoint_block_hash_hex='ab'*32,checkpoint_state_hash_hex='cd'*32)
                (root/journey.OPERATIONAL_STOPPED).write_text(json.dumps(checkpoint))
                clock=dict(schema=journey.operational_clock_schema(),root=str(root),
                    owner_decision_sha256=journey.OPERATIONAL_OWNER_SHA,
                    time_owner_decision_sha256=journey.OPERATIONAL_TRANSFER_MASTER_SHA,
                    selection_sha256=journey.sha(root/journey.OPERATIONAL_SELECTION),
                    permit_sha256=journey.OPERATIONAL_TAIL_PERMIT_SHA,boot_id='test-boot',
                    started_monotonic_ns=10**9,action_deadline_monotonic_ns=6601*10**9,deadline_monotonic_ns=7201*10**9,
                    start_unix=1,action_deadline_unix=6601,deadline_unix=7201,budget_seconds=7200,cleanup_reserve_seconds=600,
                    master_authorization_sha256=journey.OPERATIONAL_TRANSFER_MASTER_SHA,run_ordinal=11,
                    predecessor_clock_sha256=journey.OPERATIONAL_TRANSFER_PREDECESSOR_SHA,**checkpoint)
                with mock.patch.object(journey,'operational_selection',return_value=selected),mock.patch.object(
                        journey,'operational_time_owner',return_value=journey.OPERATIONAL_TRANSFER_MASTER_SHA):
                    self.assertEqual(journey.validate_operational_clock(clock,now=2*10**9,unix=2,boot='test-boot'),
                        (7201*10**9,6601*10**9))
                    for key,value in [('schema','cec-swaps-s08-operational-extension-clock-v7'),('run_ordinal',10),
                            ('master_authorization_sha256',journey.OPERATIONAL_FURTHER_MASTER_SHA),
                            ('predecessor_clock_sha256','00'*32),('budget_seconds',10800),('cleanup_reserve_seconds',0)]:
                        with self.subTest(key=key),self.assertRaisesRegex(RuntimeError,'CURRENT_FINITE_CLOCK'):
                            journey.validate_operational_clock(dict(clock,**{key:value}),now=2*10**9,unix=2,boot='test-boot')
                self.assertFalse((root/journey.OPERATIONAL_CLOCK).exists())
        finally:
            for name,value in saved.items():setattr(journey,name,value)


class OriginalTransferSuccessorClockTests(unittest.TestCase):
    def test_successor_uses_new_time_and_exact_old_financial_lineage(self):
        saved={name:value for name,value in vars(journey).items() if name.startswith('OPERATIONAL_')}
        try:
            with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
                root=Path(directory);journey.select_further_operational_run(12);journey.select_operational_tail()
                self.assertEqual(journey.OPERATIONAL_TIME_OWNER,journey.OPERATIONAL_TRANSFER_SUCCESSOR)
                self.assertEqual(journey.OPERATIONAL_MASTER_SHA,journey.OPERATIONAL_TRANSFER_MASTER_SHA)
                self.assertEqual(journey.operational_selected_bounds(),(6144,6143))
                self.assertIn('helper',journey.operational_mutable_roles())
                selected=dict(owner_decision_sha256=journey.OPERATIONAL_OWNER_SHA,
                    permit=dict(sha256_hex=journey.OPERATIONAL_TAIL_PERMIT_SHA))
                (root/journey.OPERATIONAL_SELECTION).write_text(json.dumps(selected))
                checkpoint=dict(checkpoint_height=5001,checkpoint_block_hash_hex='ab'*32,checkpoint_state_hash_hex='cd'*32)
                (root/journey.OPERATIONAL_STOPPED).write_text(json.dumps(checkpoint))
                start=1794496016
                clock=dict(schema=journey.operational_clock_schema(),root=str(root),owner_decision_sha256=journey.OPERATIONAL_OWNER_SHA,
                    time_owner_decision_sha256=journey.OPERATIONAL_TRANSFER_SUCCESSOR_SHA,
                    selection_sha256=journey.sha(root/journey.OPERATIONAL_SELECTION),permit_sha256=journey.OPERATIONAL_TAIL_PERMIT_SHA,
                    boot_id='test-boot',started_monotonic_ns=10**9,action_deadline_monotonic_ns=6601*10**9,deadline_monotonic_ns=7201*10**9,
                    start_unix=start,action_deadline_unix=start+6600,deadline_unix=start+7200,budget_seconds=7200,cleanup_reserve_seconds=600,
                    master_authorization_sha256=journey.OPERATIONAL_TRANSFER_MASTER_SHA,run_ordinal=12,
                    predecessor_clock_sha256=journey.OPERATIONAL_TRANSFER_PREDECESSOR_SHA,**checkpoint,**journey.operational_successor_clock_fields())
                def check(value):return journey.validate_operational_clock(value,now=2*10**9,unix=start+1,boot='test-boot')
                with mock.patch.object(journey,'operational_selection',return_value=selected),mock.patch.object(
                        journey,'operational_time_owner',return_value=journey.OPERATIONAL_TRANSFER_SUCCESSOR_SHA):
                    self.assertEqual(check(clock),(7201*10**9,6601*10**9))
                    for key in journey.operational_successor_clock_fields():
                        with self.subTest(key=key),self.assertRaisesRegex(RuntimeError,'CURRENT_FINITE_CLOCK'):
                            check(dict(clock,**{key:'00'*32}))
                    for key,value in [('schema','cec-swaps-s08-operational-extension-clock-v8'),('run_ordinal',11),
                            ('time_owner_decision_sha256',journey.OPERATIONAL_TRANSFER_MASTER_SHA),('predecessor_clock_sha256',journey.TRANSFER_STARTUP_CLOCK_SHA)]:
                        with self.subTest(key=key),self.assertRaisesRegex(RuntimeError,'CURRENT_FINITE_CLOCK'):
                            check(dict(clock,**{key:value}))
                self.assertFalse((root/journey.OPERATIONAL_CLOCK).exists())
        finally:
            for name,value in saved.items():setattr(journey,name,value)

    def test_store_correction_keeps_original_clock_and_has_closed_artifact_paths(self):
        saved={name:value for name,value in vars(journey).items() if name.startswith('OPERATIONAL_')}
        try:
            journey.select_further_operational_run(12);journey.select_operational_tail()
            clock_path=journey.OPERATIONAL_CLOCK;time_owner=journey.OPERATIONAL_TIME_OWNER
            master=journey.OPERATIONAL_MASTER_SHA;predecessor=journey.operational_installed_clock_sha()
            journey.select_operational_store_correction()
            self.assertEqual(journey.OPERATIONAL_CLOCK,clock_path)
            self.assertEqual(journey.OPERATIONAL_TIME_OWNER,time_owner)
            self.assertEqual(journey.OPERATIONAL_MASTER_SHA,master)
            self.assertEqual(journey.operational_installed_clock_sha(),predecessor)
            for name in (journey.OPERATIONAL_SELECTION,journey.OPERATIONAL_ROLES,journey.OPERATIONAL_STOPPED,journey.OPERATIONAL_READER_ADOPTION):
                self.assertTrue(name.endswith('-r15-store-corrected.json'))
            with mock.patch.object(journey,'operational_store_correction') as checked:
                self.assertEqual(journey.operational_clock_selection_sha(),journey.OPERATIONAL_STORE_ORIGINAL_SELECTION_SHA)
                checked.assert_called_once_with()
            with mock.patch.object(journey,'OPERATIONAL_RUN_ORDINAL',11):
                with self.assertRaisesRegex(RuntimeError,'EXACT_SLOT'):journey.select_operational_store_correction()
        finally:
            for name,value in saved.items():setattr(journey,name,value)

    def test_corrected_service_manifest_selects_tail_before_authority_validation(self):
        saved={name:value for name,value in vars(journey).items() if name.startswith('OPERATIONAL_')}
        try:
            with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
                root=Path(directory)
                (root/'s08-operational-extension-started-r15.json').write_text('{}')
                path=root/'s08-operational-extension-selection-r15-store-corrected.json';path.write_text('{}')
                manifest=dict(operational_run_ordinal=12,operational_store_correction=True,operational_tail_only=True,
                    operational_selection_sha256=journey.sha(path),operational_permit_sha256='11'*32,
                    parent_sha256=journey.sha(root/'s08-operational-extension-started-r15.json'),deadline_monotonic_ns=100)
                def authority(**kwargs):
                    self.assertTrue(journey.OPERATIONAL_TAIL_ONLY)
                    self.assertEqual(kwargs,dict(require_used=True))
                with mock.patch.object(journey,'completed_operational_claim'),mock.patch.object(journey,'operational_store_correction',side_effect=authority),mock.patch.object(
                        journey,'operational_selected',return_value=True),mock.patch.object(journey,'operational_selection',return_value=dict(permit=dict(sha256_hex='11'*32))),mock.patch.object(
                        journey,'validate_operational_clock',return_value=(200,100)):
                    journey.require_service_selection(manifest)
        finally:
            for name,value in saved.items():setattr(journey,name,value)

    def test_successor_has_no_unapproved_slot_after_ns4(self):
        with mock.patch.object(journey,'OPERATIONAL_RUN_ORDINAL',5):
            with self.assertRaisesRegex(RuntimeError,'EXACT_SLOT'):journey.select_further_operational_run(16)


class SuccessorTimingHostTests(unittest.TestCase):
    def test_actual_capacity_report_preserves_original_and_selects_attempt_path(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.multiple(journey,ROOT=Path(directory),
                OPERATIONAL_RUN_ORDINAL=12,OPERATIONAL_STORE_CORRECTED=True,_TIMING_HOST_PIN=dict(path='selected'),
                _TAIL_SDK_PIN=None,_TRANSFER_STARTUP_PIN=None,_OPERATIONAL_PROBE_PIN=None):
            root=Path(directory)
            old=root/'s08-original-transfer-startup-capacity-r15.json';old.write_bytes(b'original immutable report')
            (root/journey.OPERATIONAL_CLOCK).write_text(json.dumps(dict(checkpoint_height=5001)))
            checkpoint=dict(checkpoint_height=5001,checkpoint_block_hash_hex='ab'*32,checkpoint_state_hash_hex='cd'*32)
            lease=dict(clock_sha256_hex=journey.sha(root/journey.OPERATIONAL_CLOCK),selection_sha256_hex='ef'*32,
                run_ordinal=12,master_authorization_sha256=journey.OPERATIONAL_MASTER_SHA,
                predecessor_clock_sha256=journey.OPERATIONAL_TRANSFER_PREDECESSOR_SHA,**checkpoint)
            value=object.__new__(journey.Journey)
            value.native_height_bounds=lambda:(6144,6143)
            value.operational_extension=mock.Mock(_permit_digest_hex='12'*32)
            value.run=mock.Mock(manifest=dict(config_hash_hex='34'*32,profile_id_hex='56'*32))
            value.run.s08_operational_environment.return_value={key:key for key in journey.OPERATIONAL_ENVS}
            financial=dict(ready=True,completed_handovers=12,remaining_handovers=2,reserved_journal_bytes=20,max_journal_bytes=100,
                operational_extension=dict(permit_digest_hex='12'*32,max_handovers=14,max_native_height=6144,monitor_max_height=6143,effect_lease=lease))
            value.api=mock.Mock(return_value=dict(consensus_ready=True,signing_halted=False,height=5001,
                config_hash_hex='34'*32,profile_id_hex='56'*32,financial=financial))
            with mock.patch.object(journey,'operational_environment',return_value=value.run.s08_operational_environment.return_value),mock.patch.object(
                    journey,'validate_operational_clock'),mock.patch.object(journey,'operational_clock_selection_sha',return_value='ef'*32),mock.patch.object(
                    journey,'operational_checkpoint',return_value=checkpoint),mock.patch.object(journey,'operational_installed_clock_sha',return_value=journey.OPERATIONAL_TRANSFER_PREDECESSOR_SHA):
                value.require_operational_node_activation()
            self.assertEqual(old.read_bytes(),b'original immutable report')
            report=journey.read(root/'s08-operational-extension-performance-r15-timing-retry-v3-capacity.json')
            self.assertEqual(len(report['validators']),4)
            self.assertFalse(report['financial_authority'])
            self.assertEqual(report['maximum_handovers'],14)

    def test_actual_supervisor_scope_accepts_only_selected_exact_timing_pin(self):
        pin=dict(path='/retained/s08-r15-timing-host-correction-v3.json',sha256_hex='ab'*32)
        env=dict(CEC_SWAPS_S08_ROOT=str(journey.ROOT),CEC_SWAPS_S08_PHASE='transfer',
            CEC_SWAPS_S08_TIMING_HOST_CORRECTION=pin['path'],CEC_SWAPS_S08_TIMING_HOST_CORRECTION_SHA256=pin['sha256_hex'])
        with mock.patch.object(journey,'_TIMING_HOST_PIN',pin):
            journey.require_supervisor_env_scope(env)
            with self.assertRaisesRegex(RuntimeError,'ENV_SCOPE'):
                journey.require_supervisor_env_scope(dict(env,UNREVIEWED='yes'))
            for key in ('CEC_SWAPS_S08_TIMING_HOST_CORRECTION','CEC_SWAPS_S08_TIMING_HOST_CORRECTION_SHA256'):
                with self.subTest(key=key),self.assertRaisesRegex(RuntimeError,'TIMING_HOST_PIN'):
                    journey.require_supervisor_env_scope(dict(env,**{key:'crossed'}))
        with mock.patch.object(journey,'_TIMING_HOST_PIN',None):
            with self.assertRaisesRegex(RuntimeError,'ENV_SCOPE'):journey.require_supervisor_env_scope(env)

    def test_matched_startup_forecast_requires_authentic_measurements_and_preserves_tail(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.object(journey,'ROOT',Path(directory)):
            root=Path(directory)
            def write(name,value):
                path=root/name;path.write_bytes(journey.base.encoded(value))
                return dict(path=str(path),sha256_hex=journey.sha(path))
            performance=dict(status='PASS',run_ordinal=12,scope='CURRENT_NATIVE_ACTIVATION_WITH_REUSED_BLOCK_EPOCH_GATES',
                native_preopen_and_adoption_seconds=156.2836009,artifact_setup_seconds=16.5137485)
            timings=dict(stages=[dict(stage='native_startup',attempt='r15-timing-retry',status='PASS',seconds=156.2836435),
                dict(stage='provider_initialization',attempt='r15-timing-retry',status='PASS',seconds=121.8592094),
                dict(stage='original_onward_workflow',attempt='r15-timing-retry',status='PARTIAL',seconds=15.418445)])
            evidence=dict(performance=write('s08-operational-extension-performance-r15-timing-retry.json',performance),
                timings=write('s08-six-durations-r15-before-env-fix.json',timings),
                profile=write('s08-original-transfer-offline-profile-r15-store-corrected.json',
                    dict(status='PASS',full_unchanged_active_profile_check=True,duration_seconds=28.3236231)))
            correction=write(journey.TIMING_HOST_CORRECTION,dict(evidence=evidence))
            with mock.patch.object(journey,'_TIMING_HOST_PIN',correction):
                self.assertEqual(journey.timing_retry_startup_forecast(),500)
                obj=object.__new__(journey.Journey)
                obj.plan=dict(prospective_budget=dict(final_cut_accounting_replay=600,onward_and_intakes=3000,claim_reconciliation_payout=2700))
                self.assertEqual(obj.plan['prospective_budget']['onward_and_intakes']+obj.plan['prospective_budget']['final_cut_accounting_replay'],3600)
                performance['native_preopen_and_adoption_seconds']=500
                evidence['performance']=write('s08-operational-extension-performance-r15-timing-retry.json',performance)
                correction=write(journey.TIMING_HOST_CORRECTION,dict(evidence=evidence))
                with mock.patch.object(journey,'_TIMING_HOST_PIN',correction):
                    with self.assertRaisesRegex(RuntimeError,'MATCHED_STARTUP_MEASUREMENTS'):journey.timing_retry_startup_forecast()

    def test_real_main_dispatches_timing_retry_to_execution(self):
        fresh_spec=importlib.util.spec_from_file_location('s08_cli_timing_dispatch',Path(__file__).with_name('swaps-s08.py'))
        fresh=importlib.util.module_from_spec(fresh_spec)
        with mock.patch.dict(journey.os.environ,{},clear=True):fresh_spec.loader.exec_module(fresh)
        self.assertEqual(fresh.OPERATIONAL_RUN_ORDINAL,5)
        with tempfile.TemporaryDirectory() as directory,mock.patch.object(fresh,'ROOT',Path(directory)),mock.patch.object(
                fresh,'timing_host_correction') as checked,mock.patch.object(fresh,'Journey') as constructor,mock.patch.object(
                fresh,'prepare_operational_extension') as prepare:
            args=['swaps-s08.py','retry-original-transfer-timing','--root',directory,'--run-ordinal','12',
                '--timing-correction-sha256','ab'*32]
            original=fresh.base.ROOT
            try:
                with mock.patch.object(fresh.sys,'argv',args):fresh.main()
            finally:fresh.base.ROOT=original
            constructor.assert_called_once_with(operational=True)
            constructor.return_value.execute_operational.assert_called_once_with(timing_retry=True,store_correction=False,
                retry_probe=False,retry_sdk=False,resume_transfer_startup=False)
            prepare.assert_not_called()
            checked.assert_called_once_with(dict(path=str(Path(directory)/fresh.TIMING_HOST_CORRECTION),sha256_hex='ab'*32),require_unused=True)
            self.assertEqual(fresh.OPERATIONAL_RUN_ORDINAL,12)
            self.assertTrue(fresh.OPERATIONAL_TAIL_ONLY)
            self.assertTrue(fresh.OPERATIONAL_STORE_CORRECTED)

    def test_real_timing_create_then_update_preserves_history(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.multiple(journey,ROOT=Path(directory),OPERATIONAL_RUN_ORDINAL=12,
                OPERATIONAL_STORE_CORRECTED=True,_TIMING_HOST_PIN=None):
            root=Path(directory)
            journey.record_successor_timing('native_startup',journey.time.monotonic(),'FAILED_BEFORE_READY')
            path=root/'s08-six-durations-r15.json';original=path.read_bytes()
            journey.record_successor_timing('native_startup',journey.time.monotonic(),'PASS')
            self.assertEqual((root/'s08-six-durations-r15-before-host-correction.json').read_bytes(),original)
            value=journey.read(path)
            self.assertEqual([row['status'] for row in value['stages']],['FAILED_BEFORE_READY','PASS'])
            journey.record_successor_timing('provider_initialization',journey.time.monotonic(),'PASS')
            self.assertEqual(len(journey.read(path)['stages']),3)
            self.assertEqual((root/'s08-six-durations-r15-before-host-correction.json').read_bytes(),original)

    def test_timing_write_failure_is_diagnostic_and_preserves_success(self):
        with tempfile.TemporaryDirectory() as directory,mock.patch.multiple(journey,ROOT=Path(directory),OPERATIONAL_RUN_ORDINAL=12),mock.patch.object(
                journey,'replace_view',side_effect=OSError('test telemetry unavailable')),mock.patch.object(journey.sys,'stderr') as stderr:
            journey.record_successor_timing('native_startup',journey.time.monotonic(),'PASS')
            output=''.join(call.args[0] for call in stderr.write.call_args_list)
            self.assertIn('S08_TIMING_RECORD_FAILED',output)
            self.assertIn('"status": "PASS"',output)
            self.assertNotIn('FAILED_BEFORE_READY',output)



if __name__ == '__main__':
    unittest.main()
