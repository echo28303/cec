#!/usr/bin/env python3
"""Abstract G1 regressions; every native/cryptographic outcome is NOT_RUN.

Run: python3 -m unittest discover -s scripts -p test_recovery_convergence_model.py
The finite explorer is a prefix search, while multi-input and n9 cases below
are explicit reachable schedules and quorum enumeration, not exhaustive n9 BFS.
"""

from dataclasses import replace
from itertools import combinations, permutations
import unittest

from recovery_convergence_model import (
    Commit, Evidence, Model, Payment, Refused, Report, Violation, bit,
    explore, fair_tail, members, quorum, reserve_certificate, v1_split_counterexample,
    ordinary_outcome_bound, recovery_tree_admissible,
    v1_indistinguishable_transcripts,
    check_live_selection_bound,
    AdmissionBlock, ReportAdmissionModel, report_admission_deadlock, explore_report_admission,
)


def apply_all(model, state, nodes=None):
    if nodes is None:
        nodes = range(model.n)
    for node in nodes:
        while state.applied[node] < len(state.ledger):
            state = model.apply(state, node)
    return state


def report_quorum(model, state, rid, nodes=None):
    if nodes is None:
        nodes = tuple(members(model.honest, model.n))
    state = apply_all(model, state, nodes)
    for node in nodes:
        state = model.report(state, rid, node)
    return state


def publish(model, state, pid, nodes, deliver=True):
    for node in nodes:
        state = model.publish_intent(state, pid, node)
        state = model.publish_vote(state, pid, node)
        if deliver:
            state = model.deliver(state, pid, node, True)
    return state


def resolved(model, state, rid):
    return next(record.payments for record in state.ledger if record.resolve == rid)


class ConvergenceModelTests(unittest.TestCase):
    def test_arbitrary_report_admission_deadlock_retained_at_multiple_cap_scales(self):
        for cap in (1, 3):
            result = report_admission_deadlock(cap)
            self.assertTrue(result["terminal_stall_after_healing"])
            self.assertEqual(len(result["report_counts"]), 3 * cap)
            self.assertTrue(all(count == 1 for count in result["report_counts"].values()))
            self.assertTrue(all(row["refusal"] == "ReportBusyCredits"
                                for row in result["trace"][-1]["cross_reports"]))

    def test_usable_report_credit_cap_must_be_positive(self):
        with self.assertRaisesRegex(ValueError, ">=1"):
            ReportAdmissionModel(caps=(1, 0, 1, 1))

    def test_unsigned_retained_report_intent_finishes_in_healed_prefix(self):
        model = ReportAdmissionModel()
        state = model.commit(model.initial(offline=(3,)), AdmissionBlock(seals=("A", "B")))
        state = model.apply(state, 0)
        state = model.intend(state, 0, "A")
        self.assertEqual(model.credits(state, 0), 1)
        self.assertFalse(model.signers(state, "A"))
        state, count = model.heal(state)
        self.assertEqual(count, 2)
        self.assertIn("A", state.intents[0])
        self.assertIn("A", state.signed[0])

    def test_resolved_unsigned_report_returns_committed_result_without_new_signature(self):
        model = ReportAdmissionModel()
        state = model.commit(model.initial(), AdmissionBlock(seals=("A",)))
        for node in range(4):
            state = model.apply(state, node)
        state = model.intend(state, 0, "A")  # durable but unsigned before collector loss
        for node in (1, 2, 3):
            state = model.sign(model.intend(state, node, "A"), node, "A")
        state = model.resolve(state, "A")
        state = model.apply(state, 0)
        self.assertEqual(model.credits(state, 0), 0)
        for operation in (model.intend, model.sign):
            with self.assertRaisesRegex(Refused, "AlreadyCheckpointed_retained_unsigned"):
                operation(state, 0, "A")
        self.assertIn("A", state.intents[0])
        self.assertNotIn("A", state.signed[0])

    def test_same_height_complete_set_and_later_height_cannot_preempt_prefix(self):
        model = ReportAdmissionModel()
        state = model.commit(model.initial(offline=(3,)), AdmissionBlock(seals=("C", "A", "B")))
        with self.assertRaisesRegex(Refused, "complete_applied"):
            model.intend(state, 0, "A")
        state = model.apply(state, 0)
        self.assertEqual(model.work(state, 0)[0], ("A", "B", "C"))
        with self.assertRaisesRegex(Refused, "ReportBusyPrefix"):
            model.intend(state, 0, "B")
        state = model.sign(model.intend(state, 0, "A"), 0, "A")
        state = model.commit(state, AdmissionBlock(seals=("0-earlier-lexical-ID",)))
        state = model.apply(state, 0)
        self.assertEqual(model.work(state, 0)[0][0], "A")
        self.assertEqual(model.intend(state, 0, "A"), state)
        with self.assertRaisesRegex(Refused, "ReportBusyPrefix"):
            model.intend(state, 0, "0-earlier-lexical-ID")

    def test_invalid_and_consumed_work_retains_credit_until_resolve_applied_then_retry_free(self):
        model = ReportAdmissionModel()
        state = model.commit(model.initial(offline=(3,)), AdmissionBlock(seals=("A", "B")))
        for node in model.honest_nodes:
            state = model.apply(state, node)
            state = model.sign(model.intend(state, node, "A"), node, "A")
        state = model.commit(state, AdmissionBlock(invalid=("A",), already_consumed=("A",)))
        for node in model.honest_nodes:
            state = model.apply(state, node)
            self.assertEqual(model.work(state, node)[0][0], "A")
            self.assertEqual(model.credits(state, node), 1)
            with self.assertRaisesRegex(Refused, "ReportBusyPrefix"):
                model.intend(state, node, "B")
        state = model.resolve(state, "A")
        self.assertEqual(model.credits(state, 0), 1)  # global commit is not local application
        self.assertEqual(model.intend(state, 0, "A"), state)
        retained = state.signed[0]
        state = model.apply(state, 0)
        self.assertEqual(model.credits(state, 0), 0)
        self.assertEqual(model.intend(state, 0, "A"), state)
        self.assertEqual(state.signed[0], retained)
        self.assertEqual(model.credits(model.intend(state, 0, "B"), 0), 1)

    def test_bounded_report_admission_request_orders_differing_caps_delayed_heads(self):
        result = explore_report_admission()
        self.assertEqual(result["status"], "BOUNDED_ADMISSION_PASS")
        self.assertEqual(result["schedules"], 216)
        self.assertGreaterEqual(result["visited_states"], 5)
        self.assertEqual(result["healed_work_outcomes"], 648)
        self.assertGreater(result["prefix_refusals"], 0)
        self.assertEqual(result["n9"]["q"], 7)
        self.assertEqual(result["n9"]["outcomes"], 4)
        self.assertTrue(all(len(row["signers"]) == 7 for row in result["n9"]["trace"]))

    def test_report_admission_n9_constructive_progress_with_two_offline_and_more_work_than_caps(self):
        model = ReportAdmissionModel(n=9, caps=(1, 2, 1, 3, 1, 2, 1, 1, 1))
        state = model.commit(model.initial(offline=(7, 8)), AdmissionBlock(seals=("E", "D", "C", "B", "A")))
        trace = []
        state, count = model.heal(state, trace)
        self.assertEqual(count, 5)
        self.assertEqual([row["resolve"] for row in trace], ["A", "B", "C", "D", "E"])
        self.assertEqual(state.applied[7:], (0, 0))
        self.assertFalse(model.work(state)[0])
        self.assertTrue(all(model.credits(state, node) == 0 for node in model.honest_nodes))

    def test_fixed_native_actions_rejects_zero_duplicate_empty_id_and_oversize_scope(self):
        for inputs in ((), ("A", "A"), ("",), ("A", "B", "C")):
            for recovery in (False, True):
                with self.subTest(inputs=inputs, recovery=recovery), self.assertRaises(ValueError):
                    Model((Payment("invalid-scope", inputs, recovery),))
        for inputs in (("A",), ("A", "B")):
            Model((Payment("valid-abstract-scope", inputs),))
        malformed = Model((Payment("malformed-native-bytes", ("A", "B", "C"), native_valid=False),))
        with self.assertRaisesRegex(Refused, "ordinary_native_context"):
            malformed.reserve_intent(malformed.initial(), 0, 0)

    def test_explicit_live_ordinary_selection_bound_component(self):
        # A >2 compatible live set is unreachable with valid RCs touching a
        # <=2-input Seal. Exercise the explicit component refusal without
        # fabricating impossible honest signature histories or native evidence.
        for candidate_ids in ((), (0,), (0, 1)):
            check_live_selection_bound(candidate_ids)
        with self.assertRaisesRegex(Refused, "live_ordinary_selection_bound"):
            check_live_selection_bound((0, 1, 2))

    def simple(self, **kwargs):
        model = Model((Payment("P", ("A",)), Payment("R", ("A",), True)), **kwargs)
        return model, reserve_certificate(model, model.initial(), 0, (0, 1, 3))

    def test_reachable_v1_split_has_actual_reserve_predecessor(self):
        result = v1_split_counterexample()
        self.assertTrue(result["terminal_stall"])
        self.assertEqual(result["reserve_certificate_signers"], [0, 1, 3])
        self.assertEqual((result["publish_possible_signers"], result["recover_possible_signers"]), (2, 2))

    def test_v1_indistinguishable_quorum_transcripts_have_reachable_conflicting_finals(self):
        result = v1_indistinguishable_transcripts()
        self.assertTrue(result["same_transcript"])
        self.assertEqual(result["ordinary_history"]["transcript"], result["recovery_history"]["transcript"])
        self.assertEqual(result["ordinary_history"]["issued_final_signers"], [0, 2, 3])
        self.assertEqual(result["recovery_history"]["issued_final_signers"], [1, 2, 3])

    def test_reachable_v2_partial_publish_race_heals_without_recover_fences(self):
        model, state = self.simple()
        state = publish(model, state, 0, (0, 1), False)
        state = model.seal(state, 1)
        for node in (2, 3):
            state = model.apply(state, node)
            state = model.report(state, 1, node)
        with self.assertRaisesRegex(Refused, "report_quorum"):
            model.resolve(state, 1)
        state, _ = fair_tail(model, state, 1)
        self.assertEqual(resolved(model, state, 1), (0,))
        self.assertTrue(model.final(state, 0))
        self.assertFalse(model.final(state, 1))
        model.check(state)

    def test_hidden_ordinary_receipt_survives_byzantine_empty_report(self):
        model, state = self.simple()
        state = publish(model, state, 0, (0, 1, 3))
        state = model.assemble(state, 0, True)
        state = model.seal(state, 1)
        state = apply_all(model, state)
        state = model.report(state, 1, 0)
        state = model.report(state, 1, 2)
        state = model.report(state, 1, 3, omit=bit(0))
        self.assertTrue(all(not knowledge for knowledge in state.learned))
        state = model.resolve(state, 1)
        self.assertEqual(resolved(model, state, 1), (0,))
        self.assertTrue(model.final(state, 0))
        model.check(state)

    def test_late_receipt_assembly_after_resolve_from_old_inflight_votes(self):
        model, state = self.simple()
        state = publish(model, state, 0, (0, 1, 3), False)
        self.assertFalse(model.final(state, 0))
        state, _ = fair_tail(model, state, 1)
        self.assertEqual(resolved(model, state, 1), (0,))
        for node in (0, 1, 3):
            state = model.deliver(state, 0, node, True)
        state = model.assemble(state, 0, True)
        model.check(state)

    def test_unsigned_intent_is_sufficient_to_complete_original_via_checkpoint(self):
        model, state = self.simple()
        state = model.publish_intent(state, 0, 0)
        self.assertEqual(state.publish_votes[0], 0)
        state, _ = fair_tail(model, state, 1)
        self.assertEqual(resolved(model, state, 1), (0,))
        self.assertEqual(state.publish_votes[0], 0)

    def test_publish_requires_valid_reserve_certificate_and_durable_intent(self):
        model, state = self.simple()
        with self.assertRaisesRegex(Refused, "missing_durable_full_publish_intent"):
            model.publish_vote(state, 0, 0)
        with self.assertRaisesRegex(Refused, "missing_reserve_certificate"):
            model.publish_intent(replace(state, rc=0), 0, 0)

    def test_recovery_finality_is_commit_only_and_no_fast_recover_certificate(self):
        model, state = self.simple()
        state = model.seal(state, 1)
        self.assertFalse(model.final(state, 1))
        state = report_quorum(model, state, 1)
        self.assertFalse(model.final(state, 1))
        with self.assertRaisesRegex(Refused, "no_v2_fast_recovery_final"):
            model.assemble(state, 1, True)
        state = model.resolve(state, 1)
        self.assertTrue(model.final(state, 1))

    def test_seal_control_does_not_spend_append_output_or_charge_fee(self):
        model, state = self.simple()
        before = model.view(state)
        state = model.seal(state, 1)
        after = model.view(state)
        self.assertEqual(before[0], after[0])
        self.assertEqual(state.ledger[-1].payments, ())
        self.assertEqual(after[1], {"A"})
        model.check(state)

    def test_report_forbidden_until_own_node_applies_committed_seal(self):
        model, state = self.simple()
        state = model.seal(state, 1)
        with self.assertRaisesRegex(Refused, "report_before_applied_seal"):
            model.report(state, 1, 0)
        state = model.publish_intent(state, 0, 0)  # genuine lagging-node race
        state = model.publish_vote(state, 0, 0)
        state = model.apply(state, 0)
        state = model.report(state, 1, 0)
        self.assertEqual(state.reports[0].evidence[0].payment, 0)
        with self.assertRaisesRegex(Refused, "permanently_sealed"):
            model.publish_vote(state, 0, 0)

    def test_bad_report_bytes_are_rejected_and_false_claim_is_not_truth(self):
        model, state = self.simple()
        state = model.publish_intent(state, 0, 0)
        state = report_quorum(model, model.seal(state, 1), 1)
        reports = state.reports
        bad_first = [replace(reports[0], authenticated=False),
                     replace(reports[0], context="foreign-network"),
                     replace(reports[0], complete=False),
                     replace(reports[0], truncated=True),
                     replace(reports[0], seal=0),
                     replace(reports[0], seal_height=999),
                     replace(reports[0], signer=model.n),
                     replace(reports[0], evidence=(Evidence(0, 11, False),)),
                     replace(reports[0], evidence=(Evidence(0, 3),)),
                     replace(reports[0], evidence=(Evidence(0, 15, reserve_authenticated=False),)),
                     replace(reports[0], evidence=(Evidence(1, 11),)),
                     replace(reports[0], evidence=reports[0].evidence * 2)]
        for bad in bad_first:
            with self.subTest(report=bad), self.assertRaises(Refused):
                model.resolve(state, 1, (bad,) + reports[1:])
        with self.assertRaisesRegex(Refused, "duplicate_report_signer"):
            model.resolve(state, 1, (reports[0], reports[0], reports[2]))
        # A byzantine signer can assert complete=True with empty bytes. The
        # signature authenticates that claim; it cannot establish its truth.
        dishonest = replace(reports[0], signer=3, evidence=())
        proof = model.canonical_proof((dishonest,) + reports[1:])
        self.assertEqual(model.verify_reports(state, 1, proof), ())

    def test_snapshot_metadata_does_not_affect_authenticated_consensus_proof(self):
        model, state = self.simple()
        state = model.publish_intent(state, 0, 0)
        state = report_quorum(model, model.seal(state, 1), 1)
        expected = model.resolve(state, 1, state.reports).ledger
        for metadata in (0, 999, -1):
            reports = tuple(replace(report, snapshot_height=metadata) for report in state.reports)
            self.assertEqual(model.resolve(state, 1, reports).ledger, expected)

    def test_out_of_scope_candidate_and_fake_native_candidate_rejected(self):
        model = Model((Payment("P", ("A",)), Payment("R", ("A",), True), Payment("T", ("B",))))
        state = reserve_certificate(model, model.initial(), 2, (0, 1, 3))
        state = report_quorum(model, model.seal(state, 1), 1)
        bad = replace(state.reports[0], evidence=(Evidence(2, 11),))
        with self.assertRaisesRegex(Refused, "invalid_candidate_native_reserve_evidence"):
            model.resolve(state, 1, (bad,) + state.reports[1:])
        invalid = Model((Payment("not-owned", ("A",), True, owner_authorized=False),))
        with self.assertRaisesRegex(Refused, "seal_owner_native_context"):
            invalid.seal(invalid.initial(), 0)

    def test_per_nf_unique_reserve_certificates_even_with_equivocating_byzantine(self):
        model = Model((Payment("P", ("A", "B")), Payment("T", ("B",))))
        state = reserve_certificate(model, model.initial(), 0, (0, 1, 3))
        state = model.reserve_intent(state, 1, 3)  # Byzantine equivocation
        state = model.reserve_vote(state, 1, 3)
        state = model.reserve_intent(state, 1, 2)
        state = model.reserve_vote(state, 1, 2)
        for node in (0, 1):
            with self.assertRaisesRegex(Refused, "atomic_reserve_lock"):
                model.reserve_intent(state, 1, node)
        model.check(state)

    def test_whole_candidate_invalidation_survivor_and_withheld_third_payment(self):
        # W(A) is a v2 checkpoint recovery, not an impossible second conflicting
        # ordinary RC while P(A,B)'s RC remains live. P had no Publish intent.
        model = Model((Payment("P", ("A", "B")), Payment("W", ("A",), True),
                       Payment("T", ("B",)), Payment("RB", ("B",), True)))
        state = reserve_certificate(model, model.initial(), 0, (0, 1, 3))
        state, _ = fair_tail(model, state, 1)
        self.assertEqual(resolved(model, state, 1), (1,))
        state = apply_all(model, state)
        self.assertFalse(model.live(state, 0))
        self.assertTrue(model.live(state, 2))
        state = reserve_certificate(model, state, 2, (0, 1, 3))
        state = publish(model, state, 2, (0, 1, 3), False)
        state, _ = fair_tail(model, state, 3)
        self.assertEqual(resolved(model, state, 3), (2,))
        state = apply_all(model, state)
        for node in (0, 1, 2):
            with self.assertRaisesRegex(Refused, "whole_candidate_invalidated"):
                model.publish_intent(state, 0, node)
        for node in (0, 1, 3):
            state = model.deliver(state, 2, node, True)
        state = model.assemble(state, 2, True)
        model.check(state)

    def test_partial_reserve_loser_allows_reachable_ordinary_winner_then_owned_survivor(self):
        model = Model((Payment("partialPAB", ("A", "B")), Payment("ordinaryWA", ("A",)),
                       Payment("RB", ("B",), True)))
        state = model.reserve_intent(model.initial(), 0, 0)
        state = model.reserve_vote(state, 0, 0)
        state = reserve_certificate(model, state, 1, (1, 2, 3))
        state = publish(model, state, 1, (1, 2, 3))
        state = model.assemble(state, 1, True)
        state = model.checkpoint_ordinary(state, 1)
        state, _ = fair_tail(model, state, 2)
        self.assertEqual(resolved(model, state, 2), (2,))
        self.assertFalse(state.rc & bit(0))
        model.check(state)

    def test_two_overlapping_resolvers_ordered_invalidation_and_genuine_child(self):
        model = Model((Payment("RAB", ("A", "B"), True), Payment("WA", ("A",), True),
                       Payment("childB", ("B",), True, parent=0), Payment("ordinaryB", ("B",))))
        state = model.seal(model.initial(), 0)
        state = model.seal(state, 1)
        self.assertEqual(model.seal(state, 0), state)
        state = report_quorum(model, state, 1)
        state = model.resolve(state, 1)
        state = report_quorum(model, state, 0)
        state = model.resolve(state, 0)
        self.assertEqual(resolved(model, state, 0), ())
        self.assertEqual(model.view(state)[1], {"A", "B"})
        state = apply_all(model, state)
        with self.assertRaisesRegex(Refused, "permanently_sealed"):
            model.reserve_intent(state, 3, 0)
        state, _ = fair_tail(model, state, 2)
        self.assertEqual(resolved(model, state, 2), (2,))
        self.assertEqual(model.resolve(state, 0), state)  # old driver retries
        model.check(state)

    def test_multi_input_scope_extension_and_compatible_candidates_complete_atomically(self):
        model = Model((Payment("PAB", ("A", "B")), Payment("TC", ("C",)),
                       Payment("RBC", ("B", "C"), True)))
        state = reserve_certificate(model, model.initial(), 0, (0, 1, 3))
        state = reserve_certificate(model, state, 1, (0, 1, 3))
        state = model.publish_intent(state, 0, 0)
        state = model.publish_intent(state, 1, 1)
        state, _ = fair_tail(model, state, 2)
        self.assertEqual(resolved(model, state, 2), (0, 1))
        self.assertEqual(model.view(state)[0], {"A": 0, "B": 0, "C": 1})
        model.check(state)

    def test_private_wallet_child_gate_requires_invalidation_but_public_seal_has_no_lineage_gate(self):
        model = Model((Payment("RAB", ("A", "B"), True), Payment("childB", ("B",), True, parent=0)))
        state = model.seal(model.initial(), 0)
        with self.assertRaisesRegex(Refused, "child_requires_committed_parent_invalidation"):
            model.prepare_child(state, 1)
        # Both owner-authorized native candidates are live; public overlapping
        # Seal validity cannot inspect the wallet's private parent association.
        public = model.seal(state, 1)
        self.assertIn(1, model.view(public)[2])

    def test_crash_retains_intent_vote_and_report_original_state(self):
        model, state = self.simple()
        state = model.publish_intent(state, 0, 0)
        crashed = model.crash(state, 0)
        self.assertEqual(crashed.publish_intents, state.publish_intents)
        with self.assertRaisesRegex(Refused, "unavailable_signing_history"):
            model.publish_vote(crashed, 0, 0)
        state = model.restart(crashed, 0)
        state = model.publish_vote(state, 0, 0)
        state, _ = fair_tail(model, state, 1)
        self.assertEqual(resolved(model, state, 1), (0,))
        model.check(state)

    def test_report_reconstructs_from_retained_full_rc_after_collector_loss(self):
        model, state = self.simple()
        state = model.publish_intent(state, 0, 0)
        retained = state.retained_rc[0][0]
        self.assertEqual(retained.bit_count(), model.q)
        # Remove fixture collector caches, keeping actual durable node evidence.
        # Historical global issued votes remain for the signature oracle.
        no_collector = replace(state, reserve_delivered=(0, 0), rc=0)
        no_collector, _ = fair_tail(model, no_collector, 1)
        disclosed = next(r for r in no_collector.reports if r.signer == 0).evidence[0]
        self.assertEqual(disclosed.reserve_signers, retained)
        self.assertEqual(resolved(model, no_collector, 1), (0,))
        final = publish(model, state, 0, (0, 1, 3))
        final = model.assemble(final, 0, True)
        final = replace(final, reserve_delivered=(0, 0), rc=0)
        final = model.learn_receipt(final, 0, 2)
        self.assertEqual(final.retained_rc[0][2].bit_count(), model.q)
        final, _ = fair_tail(model, final, 1)
        self.assertEqual(resolved(model, final, 1), (0,))

    def test_guard_then_heal_and_missing_private_history_never_repaired_by_replay(self):
        model, state = self.simple()
        state = model.seal(state, 1)
        state = model.crash(state, 0)
        state = report_quorum(model, state, 1, (1, 2))
        with self.assertRaisesRegex(Refused, "report_quorum"):
            model.resolve(state, 1)
        state, _ = fair_tail(model, state, 1)
        self.assertTrue(model.final(state, 1))
        missing = replace(state, missing_journal=bit(0))
        with self.assertRaisesRegex(Refused, "unavailable_signing_history"):
            model.report(missing, 1, 0)
        with self.assertRaisesRegex(Refused, "missing_journal"):
            fair_tail(model, missing, 1)

    def test_all_quorum_intersections_n4_and_n9(self):
        for n, expected_q, expected_f in ((4, 3, 1), (9, 7, 2)):
            q, f = quorum(n)
            self.assertEqual((q, f), (expected_q, expected_f))
            quorums = [set(group) for group in combinations(range(n), q)]
            minimum = n
            for faulty in combinations(range(n), f):
                for left in quorums:
                    for right in quorums:
                        minimum = min(minimum, len((left & right) - set(faulty)))
            self.assertEqual(minimum, 2 * q - n - f)
            self.assertGreaterEqual(minimum, 1)
        # A six-of-nine shortcut violates the required q=7 even though this
        # particular pair still has one honest common signer. Never accept six.
        self.assertEqual(len(({0, 1, 2, 3, 4, 5} & {3, 4, 5, 6, 7, 8}) - {3, 4}), 1)
        self.assertLess(6, quorum(9)[0])

    def test_n9_seven_honest_reports_with_two_permanently_unavailable(self):
        model = Model((Payment("P", ("A",)), Payment("R", ("A",), True)), n=9)
        state = reserve_certificate(model, model.initial(), 0, (0, 1, 2, 3, 4, 7, 8))
        state = publish(model, state, 0, (0, 1, 2, 3, 4, 7, 8), False)
        state = replace(state, down=bit(7) | bit(8))
        state, _ = fair_tail(model, state, 1)
        self.assertEqual(resolved(model, state, 1), (0,))
        self.assertEqual(len(state.reports), 7)
        self.assertEqual(state.down, bit(7) | bit(8))
        model.check(state)

    def test_omitting_honest_evidence_negative_control_finds_hidden_final_conflict(self):
        model, state = self.simple()
        state = publish(model, state, 0, (0, 1, 3), False)
        state = apply_all(model, model.seal(state, 1))
        for node in (0, 1, 2):
            state = model.report(state, 1, node, bit(0), mutation_omit_honest=True)
        state = model.resolve(state, 1)
        with self.assertRaisesRegex(Violation, "hidden or late ordinary final"):
            model.check(state)

    def test_timeout_unseal_negative_control_allows_late_conflicting_final(self):
        model, state = self.simple(mutation_timeout_unseal=True)
        state = report_quorum(model, model.seal(state, 1), 1)
        state = publish(model, state, 0, (0, 1, 3), False)
        state = model.resolve(state, 1)
        with self.assertRaisesRegex(Violation, "hidden or late ordinary final"):
            model.check(state)

    def test_bounded_explorer_reports_real_state_counts_and_frontier(self):
        result = explore(max_depth=8, max_states=5000)
        self.assertEqual(result["status"], "BOUNDED_PASS")
        self.assertGreater(result["visited_states"], 1000)
        self.assertEqual(result["visited_states"], result["checked_fair_tails"])
        self.assertGreater(result["depth_frontier_states"], 0)
        self.assertEqual(result["state_budget_dropped_edges"], 0)
        self.assertGreater(result["terminal_prefixes"], 0)

    def test_invalidated_work_without_owned_survivor_continuation_is_not_episode_pass(self):
        model = Model((Payment("RAB", ("A", "B"), True), Payment("WA", ("A",), True)))
        state = model.seal(model.initial(), 0)
        state, _ = fair_tail(model, state, 1)
        with self.assertRaisesRegex(Refused, "survivor_continuation_not_supplied"):
            fair_tail(model, state, 0)

    def test_fair_tail_uses_child_with_fresh_padding_and_preserves_old_work(self):
        model = Model((Payment("RAB", ("A", "B"), True), Payment("WA", ("A",), True),
                       Payment("childBplusDummy", ("B", "D"), True, parent=0)))
        state = model.seal(model.initial(), 0)
        state, _ = fair_tail(model, state, 1)
        state, _ = fair_tail(model, state, 0)
        self.assertEqual(resolved(model, state, 0), ())
        self.assertEqual(resolved(model, state, 2), (2,))
        self.assertEqual(model.view(state)[0], {"A": 1, "B": 2, "D": 2})
        self.assertEqual(model.view(state)[1], {"A", "B", "D"})
        self.assertEqual(model.resolve(state, 0), state)
        with self.assertRaisesRegex(Refused, "no_v2_fast_recovery_final"):
            model.assemble(state, 0, True)
        model.check(state)

    def test_withheld_third_payment_and_overlapping_recovery_second_input_winner(self):
        model = Model((Payment("PAB", ("A", "B")), Payment("WA", ("A",), True),
                       Payment("TB", ("B",)), Payment("RBC", ("B", "C"), True),
                       Payment("WC", ("C",), True)))
        state = reserve_certificate(model, model.initial(), 0, (0, 1, 3))
        state, _ = fair_tail(model, state, 1)
        state = apply_all(model, state)
        state = reserve_certificate(model, state, 2, (0, 1, 3))
        state = publish(model, state, 2, (0, 1, 3), False)
        state = model.seal(state, 3)
        state, _ = fair_tail(model, state, 4)  # C checkpoint-final before R(B,C)
        self.assertFalse(model.live(state, 3))
        state, _ = fair_tail(model, state, 3)
        self.assertEqual(resolved(model, state, 3), (2,))
        for node in (0, 1, 3):
            state = model.deliver(state, 2, node, True)
        state = model.assemble(state, 2, True)
        self.assertTrue(model.final(state, 2))
        self.assertFalse(model.final(state, 3))
        model.check(state)

    def test_equivalent_reachable_losing_recovery_survivor_without_third_payment(self):
        model = Model((Payment("RBC", ("B", "C"), True), Payment("WC", ("C",), True),
                       Payment("childBplusDummy", ("B", "D"), True, parent=0)))
        state = model.seal(model.initial(), 0)
        state = report_quorum(model, state, 0)  # retained child/intents before winner
        retained = state.reports
        state, _ = fair_tail(model, state, 1)
        state, _ = fair_tail(model, state, 0)
        self.assertEqual(state.reports[:len(retained)], retained)
        self.assertEqual(resolved(model, state, 0), ())
        self.assertEqual(model.view(state)[0], {"C": 1, "B": 2, "D": 2})
        model.check(state)

    def test_cold_proposal_verification_depends_on_ledger_and_evidence_not_local_journals(self):
        model, state = self.simple()
        state = model.publish_intent(state, 0, 0)
        state = report_quorum(model, model.seal(state, 1), 1)
        cold = replace(model.initial(), ledger=state.ledger)
        self.assertEqual(model.verify_reports(cold, 1, state.reports), (0,))
        proposed = model.resolve(cold, 1, state.reports)
        warm = model.resolve(state, 1, state.reports)
        self.assertEqual(proposed.ledger, warm.ledger)

    def test_reordered_reports_competing_drivers_duplicate_exact_retry(self):
        model, state = self.simple()
        state = model.publish_intent(state, 0, 1)
        state = report_quorum(model, model.seal(state, 1), 1)
        expected = None
        for reordered in permutations(state.reports):
            if reordered != state.reports:
                with self.assertRaisesRegex(Refused, "noncanonical_report_signer_order"):
                    model.resolve(state, 1, reordered)
            # Network report order is arbitrary; proposer constructs canonical
            # bytes before consensus validation. Also exercise exact duplicates.
            proof = model.canonical_proof(reordered + (reordered[0],))
            decision = model.resolve(state, 1, proof)
            if expected is None:
                expected = decision.ledger
            self.assertEqual(decision.ledger, expected)
            # Surviving second driver needs authenticated committed input only;
            # lost collector's mutable process cache never supplies authority.
            self.assertEqual(model.resolve(decision, 1, tuple(reversed(reordered))), decision)
            self.assertEqual(model.seal(decision, 1), decision)

    def test_proposed_proof_has_exact_quorum_and_network_extra_reports_are_selected(self):
        for n in (4, 9):
            model = Model((Payment("R", ("A",), True),), n=n)
            state = apply_all(model, model.seal(model.initial(), 0))
            for node in range(n):
                state = model.report(state, 0, node)
            for count in (model.q - 1, model.q + 1):
                with self.assertRaisesRegex(Refused, "report_quorum"):
                    model.verify_reports(state, 0, state.reports[:count])
            proposed = model.canonical_proof(tuple(reversed(state.reports)))
            self.assertEqual(len(proposed), model.q)
            self.assertEqual(model.verify_reports(state, 0, proposed), ())

    def test_candidate_reference_canonical_order_on_reachable_full_evidence(self):
        model = Model((Payment("P", ("A",)), Payment("T", ("B",)), Payment("R", ("A", "B"), True)))
        state = reserve_certificate(model, model.initial(), 0, (0, 1, 3))
        state = reserve_certificate(model, state, 1, (0, 1, 3))
        state = model.publish_intent(state, 0, 0)
        state = model.publish_intent(state, 1, 0)
        state = report_quorum(model, model.seal(state, 2), 2)
        proof = state.reports
        self.assertEqual(model.verify_reports(state, 2, proof), (0, 1))
        reordered = (replace(proof[0], evidence=tuple(reversed(proof[0].evidence))),) + proof[1:]
        with self.assertRaisesRegex(Refused, "noncanonical_candidate_reference_order"):
            model.verify_reports(state, 2, reordered)
        original_bytes = proof[0].evidence
        reordered_bytes = reordered[0].evidence
        with self.assertRaisesRegex(Refused, "noncanonical_delivered_candidate_reference_order"):
            model.canonical_proof(reordered)
        self.assertEqual(proof[0].evidence, original_bytes)
        self.assertEqual(reordered[0].evidence, reordered_bytes)
        self.assertEqual(model.verify_reports(state, 2, model.canonical_proof(tuple(reversed(proof)))), (0, 1))

    def test_report_and_total_disclosed_candidate_table_cardinality_bounds(self):
        model, state = self.simple()
        state = report_quorum(model, model.seal(state, 1), 1)
        per_report = replace(state.reports[0], evidence=tuple(Evidence(pid, 11) for pid in (0, 1, 2)))
        with self.assertRaisesRegex(Refused, "per_report_candidate_bound"):
            model.verify_reports(state, 1, (per_report,) + state.reports[1:])
        # The explicit whole-table check precedes monetary validity/filtering.
        # This malformed table also necessarily exceeds a per-report cap:
        # exact q and <=2/report imply the <=2q union bound mathematically.
        oversize = tuple(replace(report, evidence=tuple(Evidence(pid, 11) for pid in ids))
                         for report, ids in zip(state.reports, ((0, 1, 2), (3, 4), (5, 6))))
        with self.assertRaisesRegex(Refused, "candidate_table_bound"):
            model.verify_reports(state, 1, oversize)

    def test_whole_block_rejects_duplicate_seal_decisions_before_state_changes(self):
        model, state = self.simple()
        state = report_quorum(model, model.seal(state, 1), 1)
        original = state.ledger
        with self.assertRaisesRegex(Refused, "duplicate_same_seal_block_decision"):
            model.resolve_block(state, ((1, state.reports), (1, state.reports)))
        self.assertEqual(state.ledger, original)
        decided = model.resolve_block(state, ((1, state.reports),))
        with self.assertRaisesRegex(Refused, "block_already_decided_seal"):
            model.resolve_block(decided, ((1, state.reports),))

    def test_whole_block_aggregate_tree_headroom_stages_atomically(self):
        payments = (Payment("RA", ("A",), True), Payment("RB", ("B",), True))
        model = Model(payments, reserve_budget=1, tree_capacity=4)
        state = model.seal(model.seal(model.initial(), 0), 1)
        state = report_quorum(model, state, 0)
        state = report_quorum(model, state, 1)
        proofs = tuple((rid, model.canonical_proof(tuple(r for r in state.reports if r.seal == rid)))
                       for rid in (0, 1))
        for rid, proof in proofs:
            self.assertTrue(model.final(model.resolve(state, rid, proof), rid))
        original = state.ledger
        with self.assertRaisesRegex(Refused, "recovery_tree_headroom"):
            model.resolve_block(state, proofs)
        self.assertEqual(state.ledger, original)
        roomy = Model(payments, reserve_budget=1, tree_capacity=6)
        accepted = roomy.resolve_block(state, proofs)
        self.assertTrue(roomy.final(accepted, 0))
        self.assertTrue(roomy.final(accepted, 1))

    def test_abstract_recovery_successor_spending_and_conservation_not_native_evidence(self):
        model = Model((Payment("R", ("A",), True), Payment("successor", ("out:R",))))
        state = model.initial()
        with self.assertRaisesRegex(Refused, "whole_candidate_invalidated"):
            model.reserve_intent(state, 1, 0)
        state, _ = fair_tail(model, state, 0)
        state = apply_all(model, state)
        state = reserve_certificate(model, state, 1, (0, 1, 3))
        state = publish(model, state, 1, (0, 1, 3))
        state = model.assemble(state, 1, True)
        state = model.checkpoint_ordinary(state, 1)
        self.assertEqual(model.values["out:R"], 9)
        self.assertEqual(model.values["out:successor"], 8)
        model.check(state)

    def test_derived_ordinary_budget_and_tree_headroom_arithmetic(self):
        self.assertEqual(ordinary_outcome_bound(4, 2), 3)
        self.assertEqual(ordinary_outcome_bound(9, 2), 2)
        self.assertFalse(recovery_tree_admissible(4, 2, 0, 2, 6))
        self.assertTrue(recovery_tree_admissible(4, 2, 1, 4, 8))
        self.assertTrue(recovery_tree_admissible(9, 2, 1, 4, 6))
        self.assertFalse(recovery_tree_admissible(9, 2, 3, 4, 6))

    def test_recovery_preserves_tree_space_for_future_ordinary_certificates(self):
        model = Model((Payment("P", ("B",)), Payment("R", ("A",), True)),
                      reserve_budget=2, tree_capacity=6)
        state = report_quorum(model, model.seal(model.initial(), 1), 1)
        with self.assertRaisesRegex(Refused, "recovery_tree_headroom"):
            model.resolve(state, 1)
        # Same control consumes neither Reserve charge nor output tree space.
        self.assertEqual(sum(row.bit_count() for row in state.reserve_intents), 0)
        self.assertEqual(sum(len(row.payments) for row in state.ledger), 0)

    def test_no_recovery_lifetime_counter_scaled_component_and_actual_capacity(self):
        # Finite cheap component fixture, NOT 2049 native payments or production
        # C13 evidence. Only actual tree capacity and Reserve headroom guard.
        payments = tuple(Payment(f"R{i}", (f"A{i}",), True) for i in range(12))
        model = Model(payments, reserve_budget=1, tree_capacity=26)
        state = model.initial()
        for rid in range(12):
            state, _ = fair_tail(model, state, rid)
        self.assertEqual(len(model.view(state)[3]), 12)
        self.assertEqual(sum(row.bit_count() for row in state.reserve_intents), 0)
        tight = Model(payments, reserve_budget=1, tree_capacity=24)
        before_last = tight.initial()
        for rid in range(11):
            before_last, _ = fair_tail(tight, before_last, rid)
        with self.assertRaisesRegex(Refused, "recovery_tree_headroom"):
            fair_tail(tight, before_last, 11)
        model.check(state)


if __name__ == "__main__":
    unittest.main()
