#!/usr/bin/env python3
"""Bounded design model, NOT CEC native/cryptographic acceptance evidence.

Payment names, integer values, owner authorization and signature provenance are
abstract public fixtures. A certificate can only use votes actually issued by
its named validators; Byzantine validators may equivocate/omit, not forge honest
votes. Durable intent, signature production, transport delivery, certificate
assembly, checkpoint commit and node application are separate transitions.

Existing Rust anchors (the v2 extension remains tentative/unimplemented):
 reserve/publish: cec-core/src/protocol.rs LocalState::{reserve,publish};
 durable intent/signature/outbox: cec-store/src/writer.rs DurableWriter::
 {reserve,publish,pending_votes,resume_pending_votes}, persist;
 delivery/assembly: cec-node/src/peer.rs {handle,vote,parse_vote},
 cec-node/src/collector.rs collect; cec-core/src/certificate.rs Certificate::collect;
 ordered committed input: cec-abci/src/application.rs CecApplication::
 {prepare_proposal,process_proposal,finalize_block,commit},
 cec-store/src/writer.rs {prepare_checkpoint,stage_checkpoint,commit_checkpoint};
 handoff: cec-wallet/src/lib.rs Wallet::{prepare_recovery,scan,receive_checkpointed}.
 New Seal/report/Resolve bytes, durable full Publish evidence, permanent per-NF
 seals and checkpoint-only recovery finality need new Rust implementations. The
 current LocalState::{recover,learn_recovery,checkpoint_with_recovery} are v1 anchors,
 not implementations of this model. Actual network barriers, fsync/SIGKILL,
 native ownership/proofs, wallet ciphertext/head atomicity, limits, amounts,
 snapshots/app hashes and native successor spending are intentionally omitted.
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass, replace
from itertools import combinations, permutations, product
import json
import time


class Refused(ValueError):
    """A modeled operation has no authority (fixed public error classes)."""


class Violation(AssertionError):
    """A safety or declared fair-tail progress obligation failed."""


def bit(index: int) -> int:
    return 1 << index


def members(mask: int, size: int):
    return (index for index in range(size) if mask & bit(index))


def updated(rows: tuple[int, ...], index: int, value: int) -> tuple[int, ...]:
    return rows[:index] + (value,) + rows[index + 1 :]


def quorum(n: int) -> tuple[int, int]:
    """Static equal-weight q=floor(2n/3)+1; f=floor((n-1)/3)."""
    return 2 * n // 3 + 1, (n - 1) // 3


def ordinary_outcome_bound(n: int, reserve_budget: int) -> int:
    """Abstract counting bound F, not a measured/native tree budget."""
    q, f = quorum(n)
    if reserve_budget < 0:
        raise ValueError("negative Reserve budget")
    return (n - f) * reserve_budget // (q - f)


def recovery_tree_admissible(n: int, reserve_budget: int, ordinary_committed: int,
                            next_tree_size: int, native_capacity: int) -> bool:
    bound = ordinary_outcome_bound(n, reserve_budget)
    if not 0 <= ordinary_committed <= bound or min(next_tree_size, native_capacity) < 0:
        return False
    return next_tree_size + 2 * (bound - ordinary_committed) <= native_capacity


def check_live_selection_bound(candidate_ids: tuple[int, ...]):
    """Fixed native ACTIONS=2 bounds live ordinary Resolve outcomes.

    Each live candidate touches at least one of Seal's <=2 distinct input IDs.
    Reserve uniqueness therefore permits <=2 compatible live candidates. Keep
    the explicit refusal even though valid issued certificates imply the bound.
    """
    if len(candidate_ids) > 2:
        raise Refused("live_ordinary_selection_bound")


@dataclass(frozen=True)
class Payment:
    name: str
    inputs: tuple[str, ...]
    recovery: bool = False
    # Private fixture lineage, NOT proposed public wire metadata. A successor
    # may add fresh dummy/padding NF with genuine authorization.
    parent: int | None = None
    # These flags stand for genuine verification, never replace it in Rust.
    native_valid: bool = True
    owner_authorized: bool = True
    fee: int = 1


@dataclass(frozen=True)
class Evidence:
    payment: int
    reserve_signers: int
    full_native_bytes: bool = True
    # Abstract signature verification oracle, computed from actually issued
    # Reserve votes by report(); forged fixture evidence must set this false.
    reserve_authenticated: bool = True


@dataclass(frozen=True)
class Report:
    seal: int
    signer: int
    seal_height: int
    snapshot_height: int  # Auxiliary simulation metadata, NOT authenticated wire bytes.
    evidence: tuple[Evidence, ...]
    context: str = "v2-fixture-network"
    authenticated: bool = True
    complete: bool = True
    truncated: bool = False


@dataclass(frozen=True)
class Commit:
    seal: int | None = None
    resolve: int | None = None
    payments: tuple[int, ...] = ()


@dataclass(frozen=True)
class State:
    reserve_intents: tuple[int, ...]
    reserve_votes: tuple[int, ...]
    reserve_delivered: tuple[int, ...]
    rc: int
    publish_intents: tuple[int, ...]
    publish_votes: tuple[int, ...]
    publish_delivered: tuple[int, ...]
    receipts: int
    learned: tuple[int, ...]
    applied: tuple[int, ...]
    retained_rc: tuple[tuple[int, ...], ...]
    down: int = 0
    crashed_once: int = 0
    missing_journal: int = 0
    reports: tuple[Report, ...] = ()
    ledger: tuple[Commit, ...] = ()


class Model:
    def __init__(self, payments: tuple[Payment, ...], n: int = 4,
                 mutation_timeout_unseal: bool = False,
                 reserve_budget: int | None = None, tree_capacity: int | None = None):
        self.payments = payments
        self.n = n
        self.q, self.f = quorum(n)
        self.honest = (1 << (n - self.f)) - 1
        self.all = (1 << n) - 1
        self.mutation_timeout_unseal = mutation_timeout_unseal
        self.reserve_budget = reserve_budget
        self.tree_capacity = tree_capacity
        if tree_capacity is not None and reserve_budget is None:
            raise ValueError("tree headroom requires existing Reserve budget")
        if len({p.name for p in payments}) != len(payments):
            raise ValueError("duplicate payment identity")
        if any(not p.inputs or any(not nf for nf in p.inputs)
               or len(set(p.inputs)) != len(p.inputs) for p in payments):
            raise ValueError("invalid atomic input scope")
        # A one-input fixture abstracts one real input plus native padding.
        # Malformed >2-input bytes can only be represented native_valid=False.
        if any(p.native_valid and len(p.inputs) > 2 for p in payments):
            raise ValueError("native ACTIONS=2 input scope bound")
        if any(p.parent is not None and not 0 <= p.parent < pid
               for pid, p in enumerate(payments)):
            raise ValueError("private fixture child lineage must be acyclic")
        # Abstract values: no actual note, witness, address, key or native proof.
        self.genesis = {nf for p in payments for nf in p.inputs if not nf.startswith("out:")}
        self.values = {nf: 10 for nf in self.genesis}
        for p in payments:
            if any(nf not in self.values for nf in p.inputs):
                raise ValueError("abstract successor must reference earlier payment output")
            self.values["out:" + p.name] = sum(self.values[nf] for nf in p.inputs) - p.fee

    def initial(self) -> State:
        zeros = (0,) * len(self.payments)
        return State(zeros, zeros, zeros, 0, zeros, zeros, zeros, 0,
                     (0,) * self.n, (0,) * self.n,
                     tuple((0,) * self.n for _ in self.payments))

    def honest_node(self, node: int) -> bool:
        return bool(self.honest & bit(node))

    def available(self, state: State, node: int):
        if not 0 <= node < self.n:
            raise Refused("signer_index")
        if state.down & bit(node) or state.missing_journal & bit(node):
            raise Refused("unavailable_signing_history")

    def view(self, state: State, height: int | None = None):
        spent: dict[str, int] = {}
        sealed: set[str] = set()
        seals: dict[int, int] = {}
        resolved: set[int] = set()
        for h, record in enumerate(state.ledger[:height], 1):
            if record.seal is not None:
                seals[record.seal] = h
                sealed.update(self.payments[record.seal].inputs)
            if record.resolve is not None:
                resolved.add(record.resolve)
            for pid in record.payments:
                for nf in self.payments[pid].inputs:
                    if nf in spent:
                        raise Violation("double committed spend")
                    spent[nf] = pid
        return spent, sealed, seals, resolved

    def live(self, state: State, pid: int, height: int | None = None) -> bool:
        spent, _, _, _ = self.view(state, height)
        funded = self.genesis | {"out:" + self.payments[done].name
                                 for record in state.ledger[:height] for done in record.payments}
        return all(nf in funded and nf not in spent for nf in self.payments[pid].inputs)

    def overlaps(self, left: int, right: int) -> bool:
        return bool(set(self.payments[left].inputs) & set(self.payments[right].inputs))

    def ordinary_ready(self, state: State, pid: int, node: int):
        self.available(state, node)
        p = self.payments[pid]
        if p.recovery or not p.native_valid or not p.owner_authorized:
            raise Refused("ordinary_native_context")
        height = state.applied[node]
        if not self.live(state, pid, height):
            raise Refused("whole_candidate_invalidated")
        if self.honest_node(node):
            _, sealed, _, _ = self.view(state, height)
            if set(p.inputs) & sealed and not self.mutation_timeout_unseal:
                raise Refused("permanently_sealed")

    def reserve_intent(self, state: State, pid: int, node: int) -> State:
        self.ordinary_ready(state, pid, node)
        if self.honest_node(node):
            if self.reserve_budget is not None and not state.reserve_intents[pid] & bit(node):
                charges = sum(bool(signers & bit(node)) for signers in state.reserve_intents)
                if charges >= self.reserve_budget:
                    raise Refused("ordinary_monotonic_reserve_budget")
            for other, signers in enumerate(state.reserve_intents):
                if other != pid and signers & bit(node) and self.overlaps(pid, other):
                    if self.live(state, other, state.applied[node]):
                        raise Refused("atomic_reserve_lock")
        return replace(state, reserve_intents=updated(
            state.reserve_intents, pid, state.reserve_intents[pid] | bit(node)))

    def reserve_vote(self, state: State, pid: int, node: int) -> State:
        self.ordinary_ready(state, pid, node)
        if not state.reserve_intents[pid] & bit(node):
            raise Refused("missing_durable_reserve_intent")
        return replace(state, reserve_votes=updated(
            state.reserve_votes, pid, state.reserve_votes[pid] | bit(node)))

    def deliver(self, state: State, pid: int, node: int, publish=False) -> State:
        votes = state.publish_votes if publish else state.reserve_votes
        if not votes[pid] & bit(node):
            raise Refused("unsigned_message")
        rows = state.publish_delivered if publish else state.reserve_delivered
        key = "publish_delivered" if publish else "reserve_delivered"
        return replace(state, **{key: updated(rows, pid, rows[pid] | bit(node))})

    def assemble(self, state: State, pid: int, publish=False) -> State:
        p = self.payments[pid]
        if p.recovery:
            raise Refused("no_v2_fast_recovery_final")
        votes = state.publish_delivered if publish else state.reserve_delivered
        if votes[pid].bit_count() < self.q:
            raise Refused("insufficient_quorum")
        if publish and not state.rc & bit(pid) and not any(
                signers.bit_count() >= self.q for signers in state.retained_rc[pid]):
            raise Refused("missing_reserve_certificate")
        return replace(state, **{
            "receipts" if publish else "rc":
            (state.receipts if publish else state.rc) | bit(pid)})

    def publish_intent(self, state: State, pid: int, node: int) -> State:
        self.ordinary_ready(state, pid, node)
        if not state.rc & bit(pid) and state.retained_rc[pid][node].bit_count() < self.q:
            raise Refused("missing_reserve_certificate")
        # The bit represents retained COMPLETE payment bytes + validated RC;
        # unlike v1, unsigned durable intents are enumerated in reports too.
        retained = state.retained_rc[pid][node] or state.reserve_delivered[pid]
        evidence = (state.retained_rc[:pid]
                    + (updated(state.retained_rc[pid], node, retained),)
                    + state.retained_rc[pid + 1:])
        return replace(state, publish_intents=updated(
            state.publish_intents, pid, state.publish_intents[pid] | bit(node)), retained_rc=evidence)

    def publish_vote(self, state: State, pid: int, node: int) -> State:
        self.ordinary_ready(state, pid, node)
        if self.honest_node(node) and not state.publish_intents[pid] & bit(node):
            raise Refused("missing_durable_full_publish_intent")
        if not state.rc & bit(pid) and state.retained_rc[pid][node].bit_count() < self.q:
            raise Refused("missing_reserve_certificate")
        return replace(state, publish_votes=updated(
            state.publish_votes, pid, state.publish_votes[pid] | bit(node)))

    def learn_receipt(self, state: State, pid: int, node: int) -> State:
        self.available(state, node)
        if not state.receipts & bit(pid):
            raise Refused("missing_ordinary_receipt")
        # Learning a complete receipt delivers its full RC bytes, even if the
        # old collector disappeared. The oracle selects an actually retained
        # certificate, not a reconstructed enum or fabricated signer list.
        retained = state.retained_rc[pid][node] or next(
            (signers for signers in (state.reserve_delivered[pid],) + state.retained_rc[pid]
             if signers.bit_count() >= self.q), 0)
        evidence = (state.retained_rc[:pid]
                    + (updated(state.retained_rc[pid], node, retained),)
                    + state.retained_rc[pid + 1:])
        return replace(state, learned=updated(state.learned, node, state.learned[node] | bit(pid)),
                       retained_rc=evidence)

    def seal(self, state: State, rid: int) -> State:
        p = self.payments[rid]
        _, _, seals, _ = self.view(state)
        if rid in seals:
            return state  # retry identity is idempotent, no fee/tree/spend
        if not p.recovery or not p.native_valid or not p.owner_authorized:
            raise Refused("seal_owner_native_context")
        if not self.live(state, rid):
            raise Refused("seal_invalid_candidate")
        return replace(state, ledger=state.ledger + (Commit(seal=rid),))

    def prepare_child(self, state: State, pid: int) -> Payment:
        """Private Wallet::prepare_recovery fixture gate, NOT public Seal validity.

        Public Seal validation uses genuine native authorization and committed
        monetary state only. No parent/child relationship is published or queried
        by consensus. This gate models the retained wallet's conservative retry.
        """
        p = self.payments[pid]
        if p.parent is None:
            raise Refused("wallet_child_missing_private_lineage")
        parent = self.payments[p.parent]
        if not parent.recovery or self.live(state, p.parent):
            raise Refused("child_requires_committed_parent_invalidation")
        spent, _, _, _ = self.view(state)
        if not set(p.inputs) & (set(parent.inputs) - set(spent)):
            raise Refused("child_missing_owned_survivor")
        if not p.native_valid or not p.owner_authorized or not self.live(state, pid):
            raise Refused("wallet_child_native_authority")
        return p

    def apply(self, state: State, node: int) -> State:
        self.available(state, node)
        if state.applied[node] >= len(state.ledger):
            return state
        return replace(state, applied=updated(state.applied, node, state.applied[node] + 1))

    def report(self, state: State, rid: int, node: int, omit: int = 0,
               mutation_omit_honest=False) -> State:
        self.available(state, node)
        height = state.applied[node]
        _, _, seals, _ = self.view(state, height)
        if rid not in seals:
            raise Refused("report_before_applied_seal")
        if any(r.seal == rid and r.signer == node for r in state.reports):
            return state
        eligible = []
        for pid, p in enumerate(self.payments):
            retained = state.publish_intents[pid] & bit(node) or state.learned[node] & bit(pid)
            if not p.recovery and retained and self.overlaps(rid, pid) and self.live(state, pid, height):
                if omit & bit(pid):
                    if self.honest_node(node) and not mutation_omit_honest:
                        raise Refused("honest_report_omission")
                    continue
                signers = state.retained_rc[pid][node]
                authentic = not bool(signers & ~state.reserve_votes[pid])
                eligible.append(Evidence(pid, signers, reserve_authenticated=authentic))
        report = Report(rid, node, seals[rid], height, tuple(eligible))
        return replace(state, reports=state.reports + (report,))

    def canonical_proof(self, delivered: tuple[Report, ...]) -> tuple[Report, ...]:
        """Construct proposed bytes from reordered/duplicated network delivery.

        Exactly q unique signer reports are selected in signer order. Only the
        unsigned outer envelope is sorted; signed report reference bytes are
        immutable and noncanonical reference lists are refused, never repaired.
        Candidate indices stand for canonical transaction IDs in this fixture.
        Evidence cardinality/authenticity is checked by verify_reports, not
        repaired here. Honest report retransmission is identical; conflicting
        report statements from one signer are retained as a refused conflict.
        snapshot_height is excluded from the authenticated statement comparison.
        """
        unique = {}
        for report in delivered:
            if tuple(e.payment for e in report.evidence) != tuple(sorted(e.payment for e in report.evidence)):
                raise Refused("noncanonical_delivered_candidate_reference_order")
            old = unique.get(report.signer)
            if old is not None and replace(old, snapshot_height=0) != replace(report, snapshot_height=0):
                raise Refused("conflicting_delivered_report_statement")
            unique[report.signer] = report
        if len(unique) < self.q:
            raise Refused("report_quorum")
        return tuple(unique[signer] for signer in sorted(unique)[:self.q])

    def verify_reports(self, state: State, rid: int, reports: tuple[Report, ...]) -> tuple[int, ...]:
        _, _, seals, _ = self.view(state)
        if rid not in seals:
            raise Refused("unknown_seal")
        if len(reports) != self.q:
            raise Refused("report_quorum")
        if len({r.signer for r in reports}) != len(reports):
            raise Refused("duplicate_report_signer")
        if tuple(r.signer for r in reports) != tuple(sorted(r.signer for r in reports)):
            raise Refused("noncanonical_report_signer_order")
        # Bound the whole disclosed table, including now-invalid candidates,
        # before filtering against committed state. The explicit union bound
        # is redundant with exact q and <=2/report, and documents the wire cap.
        if len({e.payment for r in reports for e in r.evidence}) > 2 * self.q:
            raise Refused("candidate_table_bound")
        candidates = set()
        for report in reports:
            if (report.seal != rid or report.seal_height != seals[rid]
                or report.context != "v2-fixture-network" or not report.authenticated
                or not report.complete or report.truncated
                or not 0 <= report.signer < self.n):
                raise Refused("invalid_report_context_completeness")
            if len(report.evidence) > 2:
                raise Refused("per_report_candidate_bound")
            if len({e.payment for e in report.evidence}) != len(report.evidence):
                raise Refused("duplicate_report_candidate")
            if tuple(e.payment for e in report.evidence) != tuple(sorted(e.payment for e in report.evidence)):
                raise Refused("noncanonical_candidate_reference_order")
            for evidence in report.evidence:
                pid = evidence.payment
                if not 0 <= pid < len(self.payments):
                    raise Refused("invalid_candidate_index")
                p = self.payments[pid]
                if (p.recovery or not self.overlaps(pid, rid) or not p.native_valid
                    or not p.owner_authorized or not evidence.full_native_bytes
                    or not evidence.reserve_authenticated
                    or evidence.reserve_signers & ~self.all
                    or evidence.reserve_signers.bit_count() < self.q):
                    raise Refused("invalid_candidate_native_reserve_evidence")
                if self.live(state, pid):
                    candidates.add(pid)
        chosen = tuple(sorted(candidates))
        check_live_selection_bound(chosen)
        for left, right in combinations(chosen, 2):
            if self.overlaps(left, right):
                raise Refused("incompatible_live_reserve_certificates")
        return chosen

    def resolve(self, state: State, rid: int, reports: tuple[Report, ...] | None = None) -> State:
        _, _, _, resolved = self.view(state)
        if rid in resolved:
            return state
        if reports is None:
            reports = self.canonical_proof(tuple(r for r in state.reports if r.seal == rid))
        chosen = self.verify_reports(state, rid, reports)
        if not chosen and self.live(state, rid):
            chosen = (rid,)
        if self.tree_capacity is not None:
            committed = [pid for record in state.ledger for pid in record.payments]
            next_size = 2 * (len(committed) + len(chosen))
            ordinary = sum(not self.payments[pid].recovery for pid in committed + list(chosen))
            if next_size > self.tree_capacity:
                raise Refused("actual_tree_capacity")
            if any(self.payments[pid].recovery for pid in chosen) and not recovery_tree_admissible(
                    self.n, self.reserve_budget, ordinary, next_size, self.tree_capacity):
                raise Refused("recovery_tree_headroom")
        # Empty resolution of an invalid R grants no input release. A new
        # genuine survivor child may be sealed; the old seal remains permanent.
        return replace(state, ledger=state.ledger + (Commit(resolve=rid, payments=chosen),))

    def resolve_block(self, state: State,
                      decisions: tuple[tuple[int, tuple[Report, ...]], ...]) -> State:
        """Stage one proposed block atomically, including aggregate headroom.

        This abstracts framing/application as ordered Commit records, not the
        actual ABCI height or app hash. A caller cannot recycle one Seal decision
        twice in the block or count tree headroom independently per entry.
        """
        if len({rid for rid, _ in decisions}) != len(decisions):
            raise Refused("duplicate_same_seal_block_decision")
        if any(rid in self.view(state)[3] for rid, _ in decisions):
            raise Refused("block_already_decided_seal")
        staged = state
        for rid, proof in decisions:
            staged = self.resolve(staged, rid, proof)
        self.check(staged, state)
        return staged

    def checkpoint_ordinary(self, state: State, pid: int) -> State:
        if not state.receipts & bit(pid) or not self.live(state, pid):
            raise Refused("ordinary_checkpoint_authority")
        if self.tree_capacity is not None:
            size = 2 * (sum(len(record.payments) for record in state.ledger) + 1)
            if size > self.tree_capacity:
                raise Refused("actual_tree_capacity")
        return replace(state, ledger=state.ledger + (Commit(payments=(pid,)),))

    def final(self, state: State, pid: int) -> bool:
        # Ordinary receipts are protected before checkpoint. Recovery finality
        # requires an actual ordered committed monetary decision, never Seal,
        # report quorum, proposed bytes or a fabricated Recover certificate.
        return (not self.payments[pid].recovery and bool(state.receipts & bit(pid))) or any(
            pid in record.payments for record in state.ledger)

    def crash(self, state: State, node: int) -> State:
        self.available(state, node)
        if state.crashed_once & bit(node):
            raise Refused("bounded_crash_budget")
        return replace(state, down=state.down | bit(node), crashed_once=state.crashed_once | bit(node))

    def restart(self, state: State, node: int) -> State:
        return replace(state, down=state.down & ~bit(node))

    def check(self, state: State, before: State | None = None):
        spent, sealed, _, _ = self.view(state)
        if before is not None:
            for key in ("reserve_intents", "reserve_votes", "reserve_delivered",
                        "publish_intents", "publish_votes", "publish_delivered", "learned"):
                if any(old & ~new for old, new in zip(getattr(before, key), getattr(state, key))):
                    raise Violation("durable signing history regressed")
            if before.rc & ~state.rc or before.receipts & ~state.receipts:
                raise Violation("prior certificate authority erased")
            if any(old and old != new for old_rows, new_rows in zip(before.retained_rc, state.retained_rc)
                   for old, new in zip(old_rows, new_rows)):
                raise Violation("retained full Reserve evidence altered")
            if state.ledger[:len(before.ledger)] != before.ledger:
                raise Violation("committed decision prefix regressed")
            if any(a > b for a, b in zip(before.applied, state.applied)):
                raise Violation("node applied history regressed")
            if not self.view(before)[1] <= sealed:
                raise Violation("raw survivor unsealed")
        for pid, p in enumerate(self.payments):
            if state.publish_votes[pid] & self.honest & ~state.publish_intents[pid]:
                raise Violation("honest Publish escaped before durable full intent")
            for node in members(state.publish_intents[pid] & self.honest, self.n):
                if state.retained_rc[pid][node].bit_count() < self.q:
                    raise Violation("durable Publish intent lacks full Reserve certificate")
            if state.publish_delivered[pid] & ~state.publish_votes[pid]:
                raise Violation("forged Publish signature")
            if state.reserve_delivered[pid] & ~state.reserve_votes[pid]:
                raise Violation("forged Reserve signature")
            if state.publish_votes[pid].bit_count() >= self.q or state.receipts & bit(pid):
                if any(nf in spent and spent[nf] != pid for nf in p.inputs):
                    raise Violation("hidden or late ordinary final conflicts with committed outcome")
            if p.recovery and (state.publish_votes[pid] or state.receipts & bit(pid)):
                raise Violation("v2 fast recovery final exists")
        live_rc = [pid for pid in members(state.rc, len(self.payments)) if self.live(state, pid)]
        if any(self.overlaps(a, b) for a, b in combinations(live_rc, 2)):
            raise Violation("conflicting live Reserve certificates")
        # Abstract conservation: each committed payment replaces its inputs with
        # one fake output plus fee. No claim about native note ranges/proofs.
        initial_value = sum(self.values[nf] for nf in self.genesis)
        funded = self.genesis | {"out:" + self.payments[pid].name
                                 for record in state.ledger for pid in record.payments}
        remaining = sum(self.values[nf] for nf in funded if nf not in spent)
        fees = 0
        for record in state.ledger:
            for pid in record.payments:
                p = self.payments[pid]
                total = sum(self.values[nf] for nf in p.inputs)
                if not 0 < p.fee < total:
                    raise Violation("abstract amount domain")
                fees += p.fee
        if initial_value != remaining + fees:
            raise Violation("abstract conservation")


def reserve_certificate(model: Model, state: State, pid: int, signers: tuple[int, ...]) -> State:
    """Reachable prelude, never manufacture a certificate or predecessor label."""
    for node in signers:
        state = model.reserve_intent(state, pid, node)
        state = model.reserve_vote(state, pid, node)
        state = model.deliver(state, pid, node)
    return model.assemble(state, pid)


def fair_tail(model: Model, state: State, rid: int,
              trace: list[str] | None = None) -> tuple[State, int]:
    """One explicit weakly fair tail, not universal scheduler fairness proof.

    Assumes intact n-f honest journals, healed delivery, available checkpoint
    service, fixed finite request set and surviving driver able to retry public
    state. Byzantine signer may permanently withhold. Applies committed prefix,
    gathers n-f honest reports and retries Resolve. Genuine authorized finite
    survivor children must be supplied if another input invalidates a candidate.
    No all-n wait or timeout release. Checks EVERY original scope NF consumed,
    not merely an invalidated work record marked resolved. The explorer checks
    this tail from every visited prefix.
    """
    steps = 0
    if trace is None:
        trace = []
    for node in members(model.honest, model.n):
        if state.missing_journal & bit(node):
            raise Refused("fair_tail_assumption_missing_journal")
        if state.down & bit(node):
            trace.append(f"heal: restart retained honest journal {node}")
            state = model.restart(state, node)
            steps += 1
    if rid not in model.view(state)[2]:
        if model.payments[rid].parent is not None:
            model.prepare_child(state, rid)
        trace.append(f"heal: commit Seal {model.payments[rid].name}")
        state = model.seal(state, rid)
        steps += 1
    for node in members(model.honest, model.n):
        while state.applied[node] < len(state.ledger):
            trace.append(f"heal: apply committed prefix at honest {node}")
            state = model.apply(state, node)
            steps += 1
        trace.append(f"heal: complete report from honest {node}")
        state = model.report(state, rid, node)
        steps += 1
    if rid not in model.view(state)[3]:
        reports = model.canonical_proof(tuple(r for r in state.reports
                                             if r.seal == rid and model.honest_node(r.signer)))
        trace.append(f"heal: surviving driver Resolve {model.payments[rid].name} from q honest reports")
        state = model.resolve(state, rid, reports)
        steps += 1
    model.check(state)
    if rid not in model.view(state)[3]:
        raise Violation("terminal stall after declared fair tail")
    # Empty Resolve of invalid R(A,B) retires work; owned B still needs a genuine
    # new child, preserving all seals and original signing history.
    while True:
        spent, _, _, _ = model.view(state)
        survivors = set(model.payments[rid].inputs) - set(spent)
        if not survivors:
            break
        children = [pid for pid, p in enumerate(model.payments)
                    if p.parent == rid and model.live(state, pid)
                    and set(p.inputs) & survivors]
        if not children:
            raise Refused("survivor_continuation_not_supplied")
        trace.append(f"heal: construct authorized survivor child {model.payments[children[0]].name}")
        state, child_steps = fair_tail(model, state, children[0], trace)
        steps += child_steps
    return state, steps


def race_actions(model: Model, state: State, mutation: str | None = None):
    """Finite n4 race alphabet: P(A), recovery R(A), one crash of honest 0."""
    calls = [("assemble RC", model.assemble, (state, 0)),
             ("assemble hidden ordinary receipt", model.assemble, (state, 0, True)),
             ("commit Seal R", model.seal, (state, 1)),
             ("driver-0 Resolve", model.resolve, (state, 1)),
             ("driver-1 duplicate Resolve", model.resolve, (state, 1))]
    for node in range(model.n):
        calls += [
            (f"deliver Reserve {node}", model.deliver, (state, 0, node)),
            (f"retain unsigned Publish intent {node}", model.publish_intent, (state, 0, node)),
            (f"sign Publish {node}", model.publish_vote, (state, 0, node)),
            (f"deliver old Publish {node}", model.deliver, (state, 0, node, True)),
            (f"apply checkpoint {node}", model.apply, (state, node)),
            (f"report full evidence {node}", model.report, (state, 1, node)),
            (f"learn hidden receipt {node}", model.learn_receipt, (state, 0, node)),
        ]
        if not model.honest_node(node) or mutation == "omit_honest":
            calls.append((f"omit candidate in report {node}", model.report,
                          (state, 1, node, bit(0), mutation == "omit_honest")))
    calls += [("crash honest 0 (retain original journal)", model.crash, (state, 0)),
              ("restart honest 0", model.restart, (state, 0))]
    for label, fn, args in calls:
        try:
            next_state = fn(*args)
        except Refused:
            continue
        if next_state != state:
            yield label, next_state


def explore(max_depth: int = 10, max_states: int = 20000,
            mutation: str | None = None) -> dict:
    """Breadth-first prefixes plus checked fair tail, finite explicit bounds."""
    if max_depth < 1 or max_states < 1:
        raise ValueError("positive exploration bounds required")
    model = Model((Payment("P", ("A",)), Payment("R", ("A",), recovery=True)),
                  mutation_timeout_unseal=mutation == "timeout_unseal")
    initial = model.initial()
    # Initial actual Reserve intents and signatures at 0,1,3. Delivery and RC
    # assembly remain adversarial transitions (RC can be assembled after Seal).
    for node in (0, 1, 3):
        initial = model.reserve_intent(initial, 0, node)
        initial = model.reserve_vote(initial, 0, node)
    queue = deque([(initial, 0)])
    paths = {initial: ()}
    edges = terminals = tails = depth_frontier = budget_frontier = max_tail = 0
    reached_depth = 0
    start = time.monotonic()
    while queue:
        state, depth = queue.popleft()
        reached_depth = max(reached_depth, depth)
        tail_trace: list[str] = []
        try:
            model.check(state)
            healed, count = fair_tail(model, state, 1, tail_trace)
            model.check(healed)
            max_tail = max(max_tail, count)
            tails += 1
        except (Violation, Refused) as error:
            return {"status": "COUNTEREXAMPLE", "mutation": mutation,
                    "violation": str(error), "trace": list(paths[state]) + tail_trace,
                    "visited_states": len(paths), "checked_states": tails,
                    "explored_edges": edges, "elapsed_seconds": round(time.monotonic() - start, 3)}
        if 1 in model.view(state)[3]:
            terminals += 1
        if depth == max_depth:
            depth_frontier += 1
            continue
        for label, successor in race_actions(model, state, mutation):
            edges += 1
            try:
                model.check(successor, state)
            except Violation as error:
                return {"status": "COUNTEREXAMPLE", "mutation": mutation,
                        "violation": str(error), "trace": list(paths[state] + (label,)),
                        "visited_states": len(paths), "checked_states": tails,
                        "explored_edges": edges,
                        "elapsed_seconds": round(time.monotonic() - start, 3)}
            if successor in paths:
                continue
            if len(paths) >= max_states:
                budget_frontier += 1
                continue
            paths[successor] = paths[state] + (label,)
            queue.append((successor, depth + 1))
    return {"status": "BOUNDED_PASS", "mutation": mutation,
            "n": model.n, "q": model.q, "f": model.f,
            "bounds": {"max_depth": max_depth, "max_states": max_states,
                       "reachable_reserve_prelude_transitions": 6,
                       "ordinary_candidates": 1, "recovery_candidates": 1,
                       "nullifiers": 1, "honest_crashes": 1,
                       "recovery_drivers": 2},
            "visited_states": len(paths), "checked_fair_tails": tails,
            "explored_edges": edges, "terminal_prefixes": terminals,
            "depth_frontier_states": depth_frontier, "state_budget_dropped_edges": budget_frontier,
            "maximum_prefix_depth": reached_depth, "maximum_fair_tail_steps": max_tail,
            "fairness": "one declared honest healing/retry tail from each prefix; no universal fairness proof",
            "elapsed_seconds": round(time.monotonic() - start, 3),
            "evidence_class": "abstract bounded component model; native NOT_RUN"}


def v1_split_counterexample() -> dict:
    model = Model((Payment("P", ("A",)), Payment("R", ("A",), recovery=True)))
    state = reserve_certificate(model, model.initial(), 0, (0, 1, 3))
    for node in (0, 1):
        state = model.publish_intent(state, 0, node)
        state = model.publish_vote(state, 0, node)
    # Separate HISTORICAL v1 rules: R has owner/native authorization; Reserve
    # history alone permits Recover, while Publish/Recover intent excludes the
    # other phase forever. n=4 permits byz3 to withhold after fencing too.
    recover_fences = 0
    for node in (2, 3):
        recover_fences = historical_v1_recover(model, state, 1, node, recover_fences)
    publish_locks = state.publish_intents[0]
    return {"status": "EXPECTED_V1_STALL", "reserve_certificate_signers": [0, 1, 3],
            "trace": ["retain/sign/deliver Reserve 0,1,3; assemble genuine abstract RC",
                      "retain/sign Publish 0,1", "retain/sign v1 Recover fences 2,3",
                      "heal; restore original signing histories; exclusion prevents both quorums"],
            "publish_possible_signers": publish_locks.bit_count(),
            "recover_possible_signers": recover_fences.bit_count(), "q": model.q,
            "terminal_stall": publish_locks.bit_count() < model.q and recover_fences.bit_count() < model.q}


def historical_v1_recover(model: Model, state: State, rid: int, node: int, fences: int) -> int:
    """Historical phase transition, isolated from all v2 operations."""
    model.available(state, node)
    p = model.payments[rid]
    if not p.recovery or not p.native_valid or not p.owner_authorized or not model.live(state, rid):
        raise Refused("v1_recover_native_authority")
    if model.honest_node(node) and any(signers & bit(node) and model.overlaps(pid, rid)
                                      for pid, signers in enumerate(state.publish_intents)):
        raise Refused("v1_publish_excludes_recover")
    # Returns retained fence AND signature, with publication only after the
    # historical exclusion check. Existing Reserve history alone is permitted.
    return fences | bit(node)


def v1_indistinguishable_transcripts() -> dict:
    """Two reachable historical histories with same q reporter transcript.

    Q={0,1,3}, faulty=3. Honest hidden signer 2 differs between histories.
    Reporter 0 retains P's actual RC+Publish; reporter 1 retains native R+Recover;
    faulty reporter 3 falsely says empty in both. An enum/round cannot choose.
    V2 rules reject the second history: no Recover fast-final signatures exist.
    """
    model = Model((Payment("P", ("A",)), Payment("R", ("A",), True)))
    prelude = reserve_certificate(model, model.initial(), 0, (0, 1, 3))
    state = model.publish_intent(prelude, 0, 0)
    state = model.publish_vote(state, 0, 0)
    fences = historical_v1_recover(model, state, 1, 1, 0)
    ordinary = model.publish_intent(state, 0, 2)
    ordinary = model.publish_vote(ordinary, 0, 2)
    ordinary = model.publish_vote(ordinary, 0, 3)
    recovery_fences = historical_v1_recover(model, state, 1, 2, fences)
    recovery_fences = historical_v1_recover(model, state, 1, 3, recovery_fences)
    transcript = [(0, "P:full-RC-and-Publish"), (1, "R:native-authorized-Recover"), (3, "false-empty")]
    return {"status": "EXPECTED_V1_AMBIGUITY", "collected_reporters": [0, 1, 3],
            "ordinary_history": {"issued_final_signers": list(members(ordinary.publish_votes[0], 4)),
                                 "transcript": transcript},
            "recovery_history": {"issued_final_signers": list(members(recovery_fences, 4)),
                                 "transcript": transcript},
            "same_transcript": ordinary.publish_votes[0].bit_count() == model.q
                               and recovery_fences.bit_count() == model.q,
            "v2_exclusion": "no independent Recover fast-final phase or certificate"}


@dataclass(frozen=True)
class AdmissionBlock:
    """Complete committed checkpoint input, not a streamed partial Seal list."""
    seals: tuple[str, ...] = ()
    resolves: tuple[str, ...] = ()
    invalid: tuple[str, ...] = ()
    already_consumed: tuple[str, ...] = ()


@dataclass(frozen=True)
class AdmissionState:
    blocks: tuple[AdmissionBlock, ...]
    applied: tuple[int, ...]
    intents: tuple[frozenset[str], ...]
    signed: tuple[frozenset[str], ...]
    offline: frozenset[int] = frozenset()


class ReportAdmissionModel:
    """Bounded storage-admission component, separate from the payment explorer.

    Future ReportIntent admission uses the first local-cap unresolved committed
    work records, ordered by (first Seal checkpoint height, SealID). Complete
    checkpoint application is atomic here. Native proof/Resolve validity,
    signatures, checkpoint service, retained journals and fsync remain oracles;
    this component proves neither monetary effects nor actual durable I/O.
    Journal byte quotas, emergency reserves and refusal-event accounting are
    omitted writer-component proof obligations; only intent-slot credits count.
    Intents/signatures remain immutable history. Active credit is released only
    after this node applies Resolve, even for invalid/AlreadyConsumed work.
    """
    def __init__(self, n=4, caps=None):
        self.n = n
        self.q, self.f = quorum(n)
        self.honest_nodes = tuple(range(n - self.f))
        self.caps = tuple(caps) if caps is not None else (1,) * n
        if len(self.caps) != n or any(cap < 1 for cap in self.caps):
            raise ValueError("every usable local ReportIntent cap must be >=1")

    def initial(self, offline=()) -> AdmissionState:
        return AdmissionState((), (0,) * self.n, (frozenset(),) * self.n,
                              (frozenset(),) * self.n, frozenset(offline))

    def work(self, state, node=None):
        blocks = state.blocks if node is None else state.blocks[:state.applied[node]]
        known = {}
        resolved = set()
        for height, block in enumerate(blocks, 1):
            for seal in block.seals:
                known.setdefault(seal, height)
            resolved.update(block.resolves)
        # Deliberately no invalid/AlreadyConsumed filter: unresolved work still
        # owns report credit and must get a committed control-only Resolve.
        return tuple(sorted(set(known) - resolved, key=lambda seal: (known[seal], seal))), resolved

    def commit(self, state, block):
        known = {seal for old in state.blocks for seal in old.seals}
        if len(set(block.seals)) != len(block.seals) or set(block.seals) & known:
            raise Refused("duplicate_committed_seal_identity")
        if not set(block.resolves) <= known:
            raise Refused("unknown_resolved_work")
        return replace(state, blocks=state.blocks + (block,))

    def apply(self, state, node):
        if node in state.offline:
            raise Refused("admission_node_offline")
        if state.applied[node] == len(state.blocks):
            return state
        # No admission transition exists between individual controls of this
        # checkpoint: its complete same-height set becomes visible together.
        return replace(state, applied=updated(state.applied, node, state.applied[node] + 1))

    def credits(self, state, node):
        _, resolved = self.work(state, node)
        return len(state.intents[node] - resolved)

    def intend(self, state, node, seal, prefix=True):
        if node in state.offline:
            raise Refused("admission_node_offline")
        if seal in state.signed[node]:
            return state  # intact exact retry: no second credit or rewrite
        unresolved, _ = self.work(state, node)
        if seal in state.intents[node]:
            if seal not in unresolved:
                raise Refused("AlreadyCheckpointed_retained_unsigned_ReportIntent")
            return state  # unfinished retained intent still owns its credit
        if seal not in unresolved:
            raise Refused("work_not_in_complete_applied_unresolved_head")
        if prefix and seal not in unresolved[:self.caps[node]]:
            raise Refused("ReportBusyPrefix")
        if self.credits(state, node) >= self.caps[node]:
            raise Refused("ReportBusyCredits")
        rows = state.intents[:node] + (state.intents[node] | {seal},) + state.intents[node + 1:]
        return replace(state, intents=rows)

    def sign(self, state, node, seal):
        if node in state.offline or seal not in state.intents[node]:
            raise Refused("missing_available_retained_ReportIntent")
        if seal in state.signed[node]:
            return state
        if seal in self.work(state, node)[1]:
            raise Refused("AlreadyCheckpointed_retained_unsigned_ReportIntent")
        rows = state.signed[:node] + (state.signed[node] | {seal},) + state.signed[node + 1:]
        return replace(state, signed=rows)

    def signers(self, state, seal):
        return tuple(node for node in range(self.n) if seal in state.signed[node])

    def resolve(self, state, seal):
        unresolved, resolved = self.work(state)
        if seal in resolved:
            return state
        if seal not in unresolved or len(self.signers(state, seal)) < self.q:
            raise Refused("admission_Resolve_report_quorum")
        return self.commit(state, AdmissionBlock(resolves=(seal,)))

    def heal(self, state, trace=None):
        """Constructive finite tail: q intact honest nodes catch up to one head.

        The lowest unresolved work is in every nonzero cap prefix. Its slot is
        retained or available; future heights cannot push it out. Commit Resolve,
        apply it to release credit, repeat. No all-n response is required.
        """
        trace = [] if trace is None else trace
        iterations = 0
        while self.work(state)[0]:
            seal = self.work(state)[0][0]
            for node in self.honest_nodes:
                while state.applied[node] < len(state.blocks):
                    state = self.apply(state, node)
                state = self.intend(state, node, seal)
                state = self.sign(state, node, seal)
            trace.append({"resolve": seal, "signers": list(self.signers(state, seal)[:self.q])})
            state = self.resolve(state, seal)
            iterations += 1
        for node in self.honest_nodes:
            while state.applied[node] < len(state.blocks):
                state = self.apply(state, node)
        if any(self.credits(state, node) for node in self.honest_nodes):
            raise Violation("healed terminal report credits still held")
        return state, iterations


def report_admission_deadlock(cap=1):
    """Retained reachable arbitrary-admission counterexample, not v2 policy."""
    model = ReportAdmissionModel(caps=(cap,) * 4)
    groups = tuple(tuple(f"{chr(65 + node)}{i}" for i in range(cap)) for node in range(3))
    seals = tuple(seal for group in groups for seal in group)
    state = model.commit(model.initial(offline=(3,)), AdmissionBlock(seals=seals))
    trace = [{"commit_complete_checkpoint": 1, "seals": list(seals), "caps": list(model.caps)}]
    for node, group in enumerate(groups):
        state = model.apply(state, node)
        for seal in group:
            state = model.intend(state, node, seal, prefix=False)
            state = model.sign(state, node, seal)
            trace.append({"node": node, "persist_sign_ReportIntent": seal})
    blocked = []
    for node in model.honest_nodes:
        for seal in seals:
            if seal not in state.intents[node]:
                try:
                    model.intend(state, node, seal, prefix=False)
                except Refused as error:
                    blocked.append({"node": node, "request": seal, "refusal": str(error)})
    trace.append({"heal_original_journals_and_delivery": True, "cross_reports": blocked})
    counts = {seal: len(model.signers(state, seal)) for seal in seals}
    stalled = all(count < model.q for count in counts.values()) and all(
        model.credits(state, node) == cap for node in model.honest_nodes)
    return {"status": "EXPECTED_ARBITRARY_ADMISSION_DEADLOCK", "n": 4, "q": 3,
            "cap": cap, "trace": trace, "report_counts": counts,
            "terminal_stall_after_healing": stalled}


def explore_report_admission():
    """216 bounded request-order schedules, delayed heads and differing caps."""
    model = ReportAdmissionModel(caps=(1, 2, 1, 1))
    state = model.commit(model.initial(offline=(3,)), AdmissionBlock(seals=("C", "B")))
    state = model.commit(state, AdmissionBlock(seals=("A",), invalid=("B",), already_consumed=("C",)))
    state = model.apply(model.apply(state, 0), 0)
    state = model.apply(state, 1)  # node2 is behind both complete checkpoints
    visited = {state}
    tails = outcomes = refused = 0
    for orders in product(tuple(permutations(("A", "B", "C"))), repeat=3):
        prefix = state
        for node, order in enumerate(orders):
            for seal in order:
                try:
                    prefix = model.intend(prefix, node, seal)
                    prefix = model.sign(prefix, node, seal)
                    visited.add(prefix)
                except Refused:
                    refused += 1
        trace = []
        healed, count = model.heal(prefix, trace)
        visited.add(healed)
        if model.work(healed)[0] or [row["resolve"] for row in trace] != ["B", "C", "A"]:
            raise Violation("prefix admission failed constructive work progress")
        tails += 1
        outcomes += count
    nine = ReportAdmissionModel(n=9, caps=(1, 2, 3, 1, 2, 1, 1, 1, 1))
    n9state = nine.commit(nine.initial(offline=(7, 8)), AdmissionBlock(seals=("D", "B", "C", "A")))
    n9trace = []
    n9state, n9count = nine.heal(n9state, n9trace)
    return {"status": "BOUNDED_ADMISSION_PASS", "schedules": tails,
            "visited_states": len(visited), "healed_work_outcomes": outcomes,
            "prefix_refusals": refused, "bounds": {"n": 4, "q": 3, "seals": 3,
                "request_orders_per_honest_node": 6, "local_caps": list(model.caps),
                "delayed_complete_checkpoint_heads": [2, 1, 0], "offline": [3]},
            "n9": {"q": nine.q, "offline": [7, 8], "outcomes": n9count, "trace": n9trace},
            "fairness": "one constructive finite honest catch-up tail per request-order schedule; no universal proof",
            "evidence_class": "abstract storage admission component; native/fsync/monetary oracles NOT_RUN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-depth", type=int, default=10)
    parser.add_argument("--max-states", type=int, default=20000)
    parser.add_argument("--mutation", choices=("omit_honest", "timeout_unseal"))
    args = parser.parse_args()
    result = explore(args.max_depth, args.max_states, args.mutation)
    result["v1_negative_control"] = v1_split_counterexample()
    result["v1_ambiguity_control"] = v1_indistinguishable_transcripts()
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["status"] == "COUNTEREXAMPLE" and args.mutation is None:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
