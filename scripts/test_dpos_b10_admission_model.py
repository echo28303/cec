#!/usr/bin/env python3
"""Finite logical model of B10-P1 admission; no cryptography or financial actors.

AuthenticatedHistory represents history already checked by the native verifier,
common evaluator, Commit and signed successor. Its entries are model facts, not
verification tokens that production may construct from caller-supplied booleans.
Run: python3 scripts/test_dpos_b10_admission_model.py
"""

from dataclasses import dataclass, replace
import unittest


class Refused(Exception):
    pass


@dataclass(frozen=True)
class Candidate:
    name: str
    context: str
    # None is the explicit NoExpiration variant in this model.
    deadline: int | None

    @property
    def identity(self):
        return (self.name, self.context, self.deadline)


@dataclass(frozen=True)
class Inclusion:
    block: str
    height: int
    index: int
    candidate: tuple
    context: str


@dataclass(frozen=True)
class HistoryEntry:
    candidate: tuple
    accepted: bool


@dataclass(frozen=True)
class HistoryBlock:
    identity: str
    height: int
    context: str
    entries: tuple[HistoryEntry, ...]
    committed: bool
    successor_authenticated: bool


class AuthenticatedHistory:
    def __init__(self, blocks):
        self.blocks = {block.identity: block for block in blocks}

    def verify(self, candidate, evidence, current_height):
        if evidence is None:
            raise Refused("missing committed admission")
        block = self.blocks.get(evidence.block)
        if (
            block is None
            or not block.committed
            or not block.successor_authenticated
            or block.height != evidence.height
            or block.context != candidate.context
            or evidence.context != candidate.context
            or evidence.candidate != candidate.identity
            or block.height >= current_height
            or not 0 <= evidence.index < len(block.entries)
        ):
            raise Refused("unauthenticated admission inclusion")
        entry = block.entries[evidence.index]
        if not entry.accepted or entry.candidate != candidate.identity:
            raise Refused("admission not accepted for exact candidate")
        if candidate.deadline is None or block.height > candidate.deadline:
            raise Refused("marker outside finite admission policy")


@dataclass(frozen=True)
class Vote:
    signer: int
    candidate: tuple


class Writer:
    def __init__(self, signer, context, history):
        self.signer = signer
        self.context = context
        self.history = history
        self.intents = {}
        self.votes = {}
        self.fees = 0
        self.finalized = set()

    def reserve(self, candidate, current_height, evidence=None):
        if candidate.context != self.context:
            raise Refused("current context mismatch")
        identity = candidate.identity
        if identity in self.intents:
            return self.votes[identity]
        if candidate.deadline is not None:
            self.history.verify(candidate, evidence, current_height)
        # Only this point models a durable financial reservation/signing duty.
        self.intents[identity] = evidence
        self.votes[identity] = Vote(self.signer, identity)
        return self.votes[identity]

    def finalize(self, candidate, votes, quorum, current_height, evidence=None):
        if candidate.context != self.context:
            raise Refused("current context mismatch")
        if (
            any(vote.candidate != candidate.identity for vote in votes)
            or len({vote.signer for vote in votes}) < quorum
        ):
            raise Refused("invalid exact-original certificate")
        if candidate.deadline is not None:
            self.history.verify(candidate, evidence, current_height)
        if candidate.identity not in self.finalized:
            self.finalized.add(candidate.identity)
            self.fees += 1


class AdmissionModelTests(unittest.TestCase):
    def setUp(self):
        self.candidate = Candidate("original", "chain/profile/authority", 5)
        self.marker = Inclusion("block-5", 5, 0, self.candidate.identity,
                                self.candidate.context)
        self.block = HistoryBlock(
            "block-5", 5, self.candidate.context,
            (HistoryEntry(self.candidate.identity, True),), True, True)
        self.history = AuthenticatedHistory([self.block])

    def writer(self, signer=0, history=None):
        return Writer(signer, self.candidate.context,
                      self.history if history is None else history)

    def test_detached_single_signer_can_backdate(self):
        # Honest receiver sees the same claim in both executions.
        timely = {"signer": 0, "claimed_height": 5, "actual_height": 5}
        forged = {"signer": 0, "claimed_height": 5, "actual_height": 8}
        observable = lambda vote: (vote["signer"], vote["claimed_height"])
        self.assertEqual(observable(timely), observable(forged))
        self.assertGreater(forged["actual_height"], self.candidate.deadline)

    def test_detached_quorum_can_first_form_late(self):
        # q-1 nonfinancial endorsements are timely; one faulty signer completes
        # the first ticket late. Claimed old heads do not prove earlier formation.
        endorsements = [(0, 5, 5), (1, 5, 5), (2, 5, 8)]
        quorum = 3
        self.assertEqual(sum(actual <= 5 for _, _, actual in endorsements), quorum - 1)
        self.assertTrue(all(claimed <= 5 for _, claimed, _ in endorsements))
        self.assertGreater(max(actual for _, _, actual in endorsements), 5)

    def test_inclusive_equality_and_late_first_reserve(self):
        writer = self.writer()
        writer.reserve(self.candidate, 8, self.marker)
        self.assertEqual(len(writer.intents), 1)

    def test_marker_after_deadline_refuses_without_financial_effect(self):
        block = replace(self.block, height=6)
        marker = replace(self.marker, height=6)
        writer = self.writer(history=AuthenticatedHistory([block]))
        with self.assertRaisesRegex(Refused, "outside finite"):
            writer.reserve(self.candidate, 8, marker)
        self.assertEqual((writer.intents, writer.votes, writer.fees), ({}, {}, 0))

    def test_queue_or_proof_start_is_not_admission(self):
        for writer_height in (5, 8):
            writer = self.writer()
            with self.assertRaisesRegex(Refused, "missing committed"):
                writer.reserve(self.candidate, writer_height)
            self.assertFalse(writer.intents)

    def test_proposal_stage_failed_raw_tx_and_missing_successor_refuse(self):
        alternatives = [
            replace(self.block, committed=False),
            replace(self.block, successor_authenticated=False),
            replace(self.block, entries=(HistoryEntry(self.candidate.identity, False),)),
        ]
        for block in alternatives:
            with self.subTest(block=block):
                writer = self.writer(history=AuthenticatedHistory([block]))
                with self.assertRaises(Refused):
                    writer.reserve(self.candidate, 8, self.marker)
                self.assertFalse(writer.intents)

    def test_crossed_stripped_changed_forged_and_future_inclusion_refuse(self):
        controls = [None, replace(self.marker, block="forged-block"),
                    replace(self.marker, height=4), replace(self.marker, index=1),
                    replace(self.marker, candidate=("other", self.candidate.context, 5)),
                    replace(self.marker, context="other-chain")]
        for evidence in controls:
            with self.subTest(evidence=evidence):
                writer = self.writer()
                with self.assertRaises(Refused):
                    writer.reserve(self.candidate, 8, evidence)
                self.assertFalse(writer.intents)
        with self.assertRaises(Refused):
            self.writer().reserve(self.candidate, 5, self.marker)
        with self.assertRaises(Refused):
            self.writer().reserve(replace(self.candidate, deadline=6), 8, self.marker)

    def test_stale_context_refuses_even_with_existing_local_duty(self):
        writer = self.writer()
        writer.reserve(self.candidate, 6, self.marker)
        writer.context = "new-context-without-installed-handover"
        with self.assertRaisesRegex(Refused, "current context"):
            writer.reserve(self.candidate, 8, self.marker)
        self.assertEqual(len(writer.intents), 1)

    def test_hidden_partial_has_portable_marker_and_exact_retry(self):
        marker = replace(self.marker, block="block-4", height=4)
        history = AuthenticatedHistory([
            replace(self.block, identity="block-4", height=4)])
        old = self.writer(0, history)
        original_vote = old.reserve(self.candidate, 5, marker)
        new = self.writer(1, history)
        self.assertFalse(new.intents)  # Local absence says nothing about old.
        new.reserve(self.candidate, 8, marker)
        self.assertIs(old.reserve(self.candidate, 9), original_vote)
        self.assertEqual(len(old.intents), 1)
        self.assertEqual(old.intents[self.candidate.identity], marker)

    def test_late_certificate_and_replay_account_once(self):
        votes = [self.writer(i).reserve(self.candidate, 8, self.marker)
                 for i in range(3)]
        observer = self.writer(3)
        observer.finalize(self.candidate, votes, 3, 9, self.marker)
        observer.finalize(self.candidate, votes, 3, 10, self.marker)
        self.assertEqual((len(observer.finalized), observer.fees), (1, 1))
        self.assertFalse(observer.intents)
        with self.assertRaises(Refused):
            observer.finalize(self.candidate, votes[:2], 3, 10, self.marker)

    def test_no_expiration_is_explicit_and_still_context_bound(self):
        unbounded = replace(self.candidate, deadline=None)
        self.assertNotEqual(unbounded.identity, self.candidate.identity)
        writer = self.writer()
        writer.reserve(unbounded, 1_000)
        with self.assertRaises(Refused):
            writer.reserve(replace(unbounded, context="other-chain"), 1_000)
        self.assertEqual(len(writer.intents), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
