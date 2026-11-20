"""The one A8 membership journey, using the selected ordinary service owner."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import time


ORIGINALS = (0, 1, 2, 3)
ENTRANT = 4
SUCCESSOR = 5
FINANCIAL_HEADER = b"CEC-PRIVATE-FINANCIAL-BOOTSTRAP-v1\0"


def run(services, a7, guard_command, retained=None, retention_phase=None):
    # The owner loaded this exact controller after the basic milestones. Its
    # launcher supplies the previously checked immutable helpers and role paths.
    live = Journey(services, a7, guard_command, retained)
    public, root = live.public, live.root
    owner = live.owner_command
    both = ORIGINALS + (ENTRANT,)
    successor_set = ORIGINALS + (SUCCESSOR,)
    if retention_phase == "after-rotation":
        live.require(retained is not None, "A8_RETENTION_REQUIRES_PREVIOUS_ATTEMPT")
        return resume_rotation(live, successor_set)
    after_return = retention_phase == "after-return"
    if not after_return:
        live.handovers(ORIGINALS)
    armed = None
    if retained is None:
        live.require(retention_phase is None, "A8_RETENTION_REQUIRES_PREVIOUS_ATTEMPT")
        live.control_phase("membership-controls")
        register = live.submit_control("register", ORIGINALS)
        enroll = live.submit_control("enroll", ORIGINALS)
        pause = live.submit_control("pause", ORIGINALS)
        bond = None
    else:
        live.require(retention_phase in (None, "pre-bond", "after-bond", "after-reserve-refusal",
                                         "after-reserve", "after-return"), "A8_RETAINED_PHASE")
        names = ("register", "enroll", "pause")
        if retention_phase in {"after-bond", "after-reserve-refusal", "after-reserve", "after-return"}:
            names += ("bond",)
        if after_return:
            names += ("return",)
        register, enroll, pause, *tails = live.retained_controls(names)
        bond = tails[0] if tails else None
        armed = tails[1] if after_return else None
    live.require(register < enroll < pause, "A8_CONTROL_ORDER")
    if bond is None:
        if not (root / "controls/bond.json").is_file():
            live.control_phase("membership-bond", seconds=600)
        bond = live.submit_control("bond", ORIGINALS)
    live.require(pause < bond, "A8_BOND_AFTER_PAUSE")
    bond_cut = live.epoch_end(bond) + 2
    live.observe_height(bond_cut, ORIGINALS)
    live.require(len(live.native_set(bond_cut)) == 4, "A8_PAUSED_BOND_REMAINS_INACTIVE")
    if not after_return:
        live.handovers(ORIGINALS)

    if retention_phase == "after-reserve-refusal":
        before = live.reconcile_refused_reservation()
        original = owner("recover-reserve", ORIGINALS)
        live.require(all(original[key] == before[key] for key in ("transaction", "candidate_sha256")),
                     "A8_RECOVERY_SAME_PROTECTED_ORIGINAL")
        submission = live.read(root / "owner-deposit-reserve-recovery.json")["submission"]
    elif retention_phase in {"after-reserve", "after-return"}:
        original, submission = live.retained_reservation()
    else:
        original = owner("reserve", ORIGINALS, deposit={
            "op": "deposit", "admission": {"policy": "no_expiration"}, "fee": 0,
            "pool": public["nodes"][0]["pool_hex"], "role": "delegation", "principal_atoms": 25,
            "source": live.read(root / "owner-genesis-membership.json")["commitment_hex"],
        })
        submission = live.read(root / "owner-deposit-submission.json")["submission"]
    live.require(original["submission"] == "RESERVED_NOT_PUBLISHED", "A8_PROTECTED_PRE_CUT_RESERVE")
    reserve = submission["reserve_b64"]
    payment, prior = live.original_artifacts(0, original["transaction"])
    live.require(prior == reserve and live.sha256(payment) == original["candidate_sha256"],
                 "A8_PRE_CUT_RESERVATION_AND_CANDIDATE")
    if not after_return:
        live.check_reservation_held(original["transaction"])
        live.mark("protected_original_reserved", transaction=original["transaction"],
                  candidate_sha256=original["candidate_sha256"],
                  reserve_sha256=live.sha256(base64.b64decode(reserve, validate=True)),
                  observed_height=live.tip(ORIGINALS))
        armed = live.submit_control("return", ORIGINALS)
    else:
        live.require(any(row["event"] == "protected_original_reserved" and
                         row["transaction"] == original["transaction"] and
                         row["reserve_sha256"] == live.sha256(base64.b64decode(reserve, validate=True))
                         for _, events in live.prior_attempts for row in events),
                     "A8_PRE_CUT_LOCKED_DUTY_PREVIOUSLY_ESTABLISHED")
    entry = live.epoch_end(armed) + 2
    live.await_entry_floor(entry, ENTRANT, ORIGINALS)
    enrollment = live.export_enrollment(entry - 1)
    live.stop((0,))
    entrant_floor, _ = live.stopped_export("entrant-floor", 0, expected=entry - 1)
    live.require(entrant_floor["app_hash_hex"] == enrollment["floor_state_hash_hex"],
                 "A8_COMMON_NATIVE_FINANCIAL_ENTRY_FLOOR")
    live.complete_stopped_history("entrant-floor", entry - 1)
    live.transfer(0, ENTRANT, "entrant-floor")
    live.bind_member(ENTRANT)
    live.launch((0, ENTRANT), create=(ENTRANT,), floors={ENTRANT: entrant_floor})
    live.check_follow_on(entry, ENTRANT, both)
    live.handovers(both)
    live.confirm_handover(4, 5, entry)
    entrant_mapping = live.financial_mapping()

    saved_payment, saved_reserve = live.original_artifacts(ENTRANT, original["transaction"])
    live.require(saved_payment == payment and saved_reserve == reserve, "A8_IMPORTED_EXACT_PROTECTED_ORIGINAL")
    live.mark("protected_original_imported", slot=ENTRANT, transaction=original["transaction"])
    live.refuse_crossed_reserve(ENTRANT, original["transaction"], payment, reserve)
    continued = owner("continue", both)
    live.require(all(continued[key] == original[key] for key in ("transaction", "candidate_sha256"))
                 and continued["submission"] in {"SUBMITTED_UNKNOWN", "CHECKPOINTED", "FINAL_NOT_YET_SPENDABLE"},
                 "A8_OWNER_EXACT_CONTINUATION")
    included = live.committed_original(original["candidate_sha256"], entry + 1, 1,
                                       lambda: live.join_financial_cut(both, 0))
    live.exact_receipt_at(included, payment, base64.b64decode(reserve, validate=True))
    confirmed = owner("confirm", both, minimum_height=included + 1)
    live.require(confirmed["transaction"] == original["transaction"] and confirmed["height"] == included
                 and confirmed["duplicate_refused"] and confirmed["claim_outputs"] == 1,
                 "A8_OWNER_EXACT_ONCE_CONFIRMATION")
    live.mark("protected_original_completed", result=confirmed)

    rotated = live.submit_control("rotate", both)
    effective = live.epoch_end(rotated) + 2
    live.await_entry_floor(effective, SUCCESSOR, both)
    live.stop((ENTRANT,))
    rotation_floor, entry_evidence = live.stopped_export(
        "rotation-floor", ENTRANT, expected=effective - 1, first_signature=entry,
    )
    live.mark("entrant_private_precommit_joined", evidence=entry_evidence["first_precommit"],
              registration=register, enrollment=enroll, funding=bond, activation_request=armed)
    live.complete_stopped_history("rotation-floor", effective - 1)
    live.transfer(ENTRANT, SUCCESSOR, "rotation-floor")
    live.bind_member(SUCCESSOR)
    live.member_role = SUCCESSOR
    live.launch((SUCCESSOR,), floors={SUCCESSOR: rotation_floor})
    live.check_follow_on(effective, SUCCESSOR, successor_set, excluded=ENTRANT)
    live.predecessor_refusal(effective, entry_evidence["floor"])
    finish_rotation(live, successor_set, entrant_mapping, confirmed, entry, effective)


def resume_rotation(live, successors):
    controls = ("register", "enroll", "pause", "bond", "return", "rotate")
    register, enroll, pause, bond, armed, rotated = live.retained_controls(controls)
    live.require(register < enroll < pause < bond < armed < rotated, "A8_RETAINED_ROTATION_CONTROL_ORDER")
    entry, effective = live.epoch_end(armed) + 2, live.epoch_end(rotated) + 2
    attempts = [(path, events) for path, events in live.prior_attempts
                if any(row["event"] == "membership_control_committed" and row["control"] == "rotate"
                       for row in events)]
    live.require(len(attempts) == 1, "A8_ONE_OBSERVED_ROTATION_ATTEMPT")
    path, events = attempts[0]

    def retained_event(name, **fields):
        rows = [row for row in events if row["event"] == name and
                all(row.get(key) == value for key, value in fields.items())]
        live.require(len(rows) == 1, "A8_RETAINED_ROTATION_EVENT_" + name.upper())
        return rows[0]

    cut = retained_event("stopped_native_export", capture="rotation-floor", role=ENTRANT, height=effective - 1)
    exported = live.root.with_name(f"{live.root.name}-{path.name}-exports") / "rotation-floor/export.json"
    live.require(live.a7.digest(exported) == cut["report_sha256"], "A8_RETAINED_ROTATION_EXPORT_DIGEST")
    report = live.read(exported)
    floor = report["floor"]["parent"]
    evidence = retained_event("entrant_private_precommit_joined", registration=register,
                              enrollment=enroll, funding=bond, activation_request=armed)["evidence"]
    live.require(floor["height"] == effective - 1 and evidence == report["first_precommit"] and
                 evidence["height"] == entry and evidence["authority_floor"]["height"] == entry - 1 and
                 evidence["key_hex"] == live.key(ENTRANT) and evidence["step"] == 3 and
                 3 * (evidence["total_power"] - evidence["key_power"]) <= 2 * evidence["total_power"] <
                 3 * evidence["signed_power"], "A8_RETAINED_ENTRANT_EXACT_PRIVATE_PRECOMMIT")

    first = retained_event("necessary_native_signature", role=SUCCESSOR, excluded_role=ENTRANT,
                           height=effective, follow_on=effective + 1)
    following = live.read(live.root / "history" / f"block-{effective + 1}.json")["result"]["block"]["last_commit"]
    address = hashlib.sha256(bytes.fromhex(live.key(SUCCESSOR))).digest()[:20].hex().upper()
    live.require(first["block_id"] == following["block_id"] and int(following["height"]) == effective and
                 any(row["validator_address"] == address and row["block_id_flag"] == 2 and row["signature"]
                     for row in following["signatures"]) and
                 3 * (first["total_power"] - first["power"]) <= 2 * first["total_power"] <
                 3 * first["signed_power"], "A8_RETAINED_SUCCESSOR_NECESSARY_SIGNATURE")
    generations = sum(SUCCESSOR in row["indices"] for row in events if row["event"] == "services_started")
    live.require(generations == 1, "A8_RETAINED_FIRST_SUCCESSOR_GENERATION")
    live.predecessor_refusal(effective, report["floor"], attempt=path, generation=generations)
    entrant_mapping = live.financial_mapping(ENTRANT, floor=floor)

    confirmed = retained_event("protected_original_completed")["result"]
    owner_lines = (path / "owner-confirm.stdout").read_text().splitlines()
    owner_results = [json.loads(line.split("A7_OWNER_RESULT ", 1)[1])
                     for line in owner_lines if "A7_OWNER_RESULT " in line]
    saved = live.read(live.root / "owner-deposit-confirmation.json")
    candidate = live.read(live.root / "owner-deposit-candidate.json")
    reserve = live.read(live.root / "owner-deposit-reserve-recovery.json")["submission"]
    receipt = retained_event("original_receipt_committed", height=confirmed["height"])
    live.require(owner_results == [confirmed] and any("1 passed; 0 failed; 0 ignored" in line for line in owner_lines) and
                 confirmed["duplicate_refused"] and confirmed["retained_lookup"] and confirmed["claim_outputs"] == 1 and
                 (confirmed["principal_atoms"], confirmed["fee"]) == (25, 0) and
                 confirmed["transaction"] == saved["transaction"] == candidate["transaction"] == reserve["tx_id_hex"] and
                 entry < confirmed["height"] == saved["height"] < rotated and
                 confirmed["claim_outputs"] == saved["outputs"] and saved["completed"] and
                 receipt["reserve_sha256"] == live.sha256(base64.b64decode(reserve["reserve_b64"], validate=True)),
                 "A8_RETAINED_OWNER_EXACT_CONFIRMATION")
    reopened = live.retained_reopen_height(effective)
    live.mark("reconciled_same_rotation_evidence", attempt=path.name, effective=effective,
              entrant_first_precommit=entry, successor_first_precommit=effective,
              protected_confirmation_height=confirmed["height"])
    finish_rotation(live, successors, entrant_mapping, confirmed, entry, effective, reopened=reopened)


def finish_rotation(live, successor_set, entrant_mapping, confirmed, entry, effective, reopened=None):
    live.handovers(successor_set)
    live.confirm_handover(5, 5, effective)
    successor_mapping = live.financial_mapping()
    live.require(successor_mapping == entrant_mapping, "A8_ROTATION_PRESERVES_FINANCIAL_MAPPING")
    live.mark("successor_mapping", mapping=successor_mapping, slot=ENTRANT, effective=effective)
    live.sample_space("after_rotation_handover")

    if reopened is None:
        reopened = live.restart_successor(successor_set)
    retained = live.owner_command("confirm-retained", successor_set, minimum_height=reopened + 1)
    live.require(retained == confirmed, "A8_OWNER_CONFIRMATION_REOPENS_EXACTLY")
    live.mark("owner_confirmation_reopened", transaction=confirmed["transaction"], height=confirmed["height"])

    # Stop the quorum-required key first so the remaining originals cannot
    # outrun the named final custody. The exporter owns the exact stopped tip.
    live.observe_financial_results(successor_set)
    live.stop((SUCCESSOR,))
    live.stop(ORIGINALS)
    final_floor, final_evidence = live.stopped_export("final-successor", SUCCESSOR, first_signature=effective)
    live.mark("successor_private_precommit_joined", evidence=final_evidence["first_precommit"])
    signed_height = final_floor["height"]
    live.complete_stopped_history("final-successor", signed_height)
    replay = live.owner_command("audit", successor_set, stopped_height=signed_height)
    live.verify_final_cut(signed_height, replay, successor_mapping, effective, final_floor)
    live.mark("membership_journey_checks_passed", entry=entry, rotation=effective,
              final=signed_height - 1, signed_successor=signed_height)


class Journey:
    def __init__(self, services, a7, guard_command, retained=None):
        self.service = services
        self.a7 = a7
        self.guard_command = guard_command
        self.require, self.read = a7.need, a7.read
        self.exports = self.root.with_name(f"{self.root.name}-{self.output.name}-exports")
        a7.b07.private_directory(self.exports)
        self.export_reports = {}
        self.previous = retained
        self.prior_attempts = self.retained_attempts(retained)

    def retained_attempts(self, latest):
        attempts = []
        seen = set()
        path = latest
        while path is not None:
            self.require(path.parent == self.root and path.resolve() == path and path not in seen,
                         "A8_RETAINED_ATTEMPT_DIRECTORY")
            seen.add(path)
            events = [self.read(record) for record in sorted(path.glob("event-*.json"))]
            self.require(bool(events) and events[-1]["event"] == "ordered_stop", "A8_RETAINED_ATTEMPT_STOP")
            lineage = [row["attempt"] for row in events if row["event"] == "retained_pre_bond_controls"]
            self.require(len(lineage) <= 1, "A8_ONE_RETAINED_PREDECESSOR")
            attempts.append((path, events))
            selection = path / "resume-selection.json"
            if selection.is_file():
                retained = self.read(selection)
                previous = self.root / retained["previous_attempt"]
                self.require(retained["schema"] in {"cec-b10-a8-before-membership-resume-v1",
                                                        "cec-b10-a8-stopped-resume-v1"} and
                             previous.parent == self.root and previous.resolve() == previous and
                             (not lineage or previous.name == lineage[0]) and
                             self.a7.digest(previous / "cleanup.json") == retained["previous_cleanup_sha256"],
                             "A8_RETAINED_ATTEMPT_SELECTION_LINEAGE")
                path = previous
            else:
                path = (self.root / lineage[0]) if lineage else None
        return list(reversed(attempts))

    def __getattr__(self, name):
        return getattr(self.service, name)

    @property
    def member_role(self):
        return self.service.member_role

    @member_role.setter
    def member_role(self, index):
        self.service.member_role = index

    @staticmethod
    def sha256(raw):
        return hashlib.sha256(raw).hexdigest()

    def control_phase(self, phase, seconds=300):
        self.a7.phase(self.owned, self.root, phase, seconds=seconds, fixture=self.fixture)

    def epoch_end(self, height):
        epoch = self.network["epoch_blocks"]
        return ((height - 1) // epoch + 1) * epoch

    def retained_controls(self, names):
        prior = [row for _, events in self.prior_attempts for row in events if row["event"] == "membership_control_committed"]
        self.require(tuple(row["control"] for row in prior) == names, "A8_RETAINED_MEMBERSHIP_ORIGINALS")
        for row in prior:
            name = row["control"]
            path = self.root / "controls" / f"{name}.candidate"
            self.require(self.a7.digest(path) == row["candidate_sha256"], "A8_RETAINED_CONTROL_BYTES_CHANGED")
            def observe():
                request = self.api(0, "get_payment_status", tx_id_hex=row["transaction"])
                if request.get("code") in {"NOT_READY", "UNAVAILABLE"}:
                    return None
                return request

            reply = self.wait(observe, "A8_RETAINED_CONTROL_READ_ONLY_API", 30)
            self.require(reply.get("ok") and reply["data"]["status"] == "CHECKPOINTED" and
                         reply["data"]["checkpoint_height"] == row["accepted_height"],
                         "A8_RETAINED_CONTROL_INCLUSION")
        self.mark("retained_pre_bond_controls", attempt=self.previous.name, originals=prior)
        return tuple(row["accepted_height"] for row in prior)

    def retained_reopen_height(self, effective):
        observed = [(attempt, row) for attempt, events in self.prior_attempts for row in events
                    if row["event"] == "used_successor_reopened"]
        if not observed:
            height = getattr(self.service, "retained_successor_reopen_height", 0)
            self.require(height > effective + 1, "A8_SUBSEQUENT_USED_SUCCESSOR_REOPEN")
            return height
        self.require(len(observed) == 1, "A8_ONE_RETAINED_USED_SUCCESSOR_REOPEN")
        attempt, row = observed[0]
        selection = self.read(attempt / "resume-selection.json")
        stopped = selection["stopped_native"]
        height = row["new_signature_height"]
        self.require(selection["phase"] == "after-rotation" and
                     row["stopped_height"] == stopped["floor_height"] == selection["native_floor"] == effective + 1 and
                     row["previous_private_height"] == stopped["highest_private_height"] < height and
                     row["previous_pid"] != row["new_pid"] and row["follow_on"] == height + 1,
                     "A8_RETAINED_REOPEN_CUSTODY_GEOMETRY")
        history = self.root / "history"
        commit = self.read(history / f"block-{height + 1}.json")["result"]["block"]["last_commit"]
        validators = self.read(history / f"validators-{height}.json")["result"]["validators"]
        power = {v["address"].upper(): int(v["voting_power"]) for v in validators}
        address = hashlib.sha256(bytes.fromhex(self.key(SUCCESSOR))).digest()[:20].hex().upper()
        signers = [s["validator_address"].upper() for s in commit["signatures"]
                   if s["block_id_flag"] == 2 and s["signature"]]
        total, signed = sum(power.values()), sum(power[signer] for signer in set(signers))
        self.require(commit["block_id"] == row["block_id"] and int(commit["height"]) == height and
                     address in signers and len(signers) == len(set(signers)) and
                     total == row["total_power"] and signed == row["signed_power"] and
                     3 * (total - power[address]) <= 2 * total < 3 * signed,
                     "A8_RETAINED_REOPEN_NECESSARY_SIGNATURE")
        native = self.service.role_home(SUCCESSOR) / "guard/journal.bin"
        financial = self.service.role_home(ENTRANT) / "writer/identity/cec-continuity.bin"
        self.require(prefix_hash(native, stopped["journal_bytes"]) == stopped["journal_sha256"] and
                     prefix_hash(financial, selection["financial_journal_bytes"]) == selection["financial_journal_sha256"],
                     "A8_RETAINED_REOPEN_PRIVATE_PREFIXES")
        self.mark("retained_used_successor_reopen", attempt=attempt.name, new_signature_height=height,
                  follow_on=height + 1, block_id=commit["block_id"])
        return height

    def completed_handovers(self):
        for path, events in [*self.prior_attempts, (self.output, self.events)]:
            for row in events:
                if row["event"] == "financial_handover":
                    directory = self.root / "collections" / (row["transition"] + "-" + path.name)
                    yield row, directory

    def submit_control(self, name, active):
        raw = (self.root / "controls" / f"{name}.candidate").read_bytes()
        checksum = self.sha256(raw)
        definition = self.read(self.root / "controls" / ("bond.json" if name == "bond" else "membership.json"))
        if name != "bond":
            definition = next(row for row in definition["controls"] if row["name"] == name)
        self.require(checksum == definition["sha256_hex"], "A8_EXACT_ENTRY_CANDIDATE")
        request = {"payment_b64": base64.b64encode(raw).decode()}
        self.a7.save(self.output / f"{name}-original.json", request)
        start = self.tip(active)
        deadline = min(self.work_end, time.monotonic() + 90)
        for attempt in range(1, 4):
            self.wait(lambda: self.common_financial_cut(active, 0), "A8_CURRENT_CONTROL_CUT",
                      deadline - time.monotonic())
            reply = self.api(0, "submit_payment", timeout=30, **request)
            self.a7.save(self.output / f"{name}-response-{attempt}.json", reply)
            if reply.get("ok"):
                break
            self.require(reply.get("code") == "NOT_READY", "A8_CONTROL_EXACT_SUBMIT_REFUSED")
        else:
            raise RuntimeError("A8_CONTROL_EXACT_SUBMIT_EXHAUSTED")
        identity = definition["identity_hex"]
        self.require(reply["data"]["tx_id_hex"] == identity, "A8_CONTROL_REPLY_ORIGINAL")
        height = self.committed_original(checksum, start + 1, 1, lambda: self.join_financial_cut(active, 0))
        def committed():
            found = self.api(0, "get_payment_status", tx_id_hex=identity)
            if found.get("ok") and found["data"]["status"] == "CHECKPOINTED":
                self.require(found["data"]["checkpoint_height"] == height, "A8_CONTROL_ACTUAL_COMMITTED_HEIGHT")
                return True
            return False
        self.wait(committed, "A8_CONTROL_COMMIT_RESULT", 45)
        self.mark("membership_control_committed", control=name, accepted_height=height,
                  transaction=identity, candidate_sha256=checksum)
        return height

    def native_set(self, height):
        _, reply = self.rpc(1, f"/validators?height={height}&per_page=100")
        rows = reply["validators"]
        return {base64.b64decode(row["pub_key"]["value"], validate=True).hex():
                int(row["voting_power"]) for row in rows}

    def key(self, index):
        return self.nodes[index]["public_key_hex"]

    def await_entry_floor(self, height, role, current):
        self.observe_height(height - 1, current)
        self.require(self.tip(current) == height - 1, "A8_FIRST_CUT_WAS_ALREADY_PASSED")
        past, selected = self.native_set(height - 1), self.native_set(height)
        own = self.key(role)
        power = selected.get(own, 0)
        total = sum(selected.values())
        self.require(len(selected) == 5 and power and own not in past and
                     3 * (total - power) <= 2 * total and 3 * power < 2 * total,
                     "A8_NECESSARY_VOTING_POWER_AT_FIRST_ELIGIBILITY")
        self.mark("pre_entry_floor_selected", role=role, emitted=height - 2, parent=height - 1, first_eligible=height,
                  previous_voting_power=past, target_voting_power=selected)

    def export_enrollment(self, height):
        area = self.root / "financial-enrollment"
        native = area / "native-prefix.bin"
        financial = area / "financial-prefix.bin"
        transition = area / "transition.bin"
        completions = list(self.completed_handovers())
        paths = [directory / "completion.bin" for _, directory in completions]
        self.require(len({row["transition"] for row, _ in completions}) == len(completions),
                     "A8_ONE_FINANCIAL_COMPLETION_PER_RETAINED_TRANSITION")
        self.require(bool(paths) and len({path for path in paths}) == len(paths), "A8_COMPLETE_ORDERED_FINANCIAL_PREFIX")
        encoded = financial_prefix(paths)
        if not financial.exists():
            self.require(not native.exists() and not transition.exists(), "A8_INCOMPLETE_RETAINED_ENROLLMENT")
            atomic_publication(financial, encoded)
        financial_proof = self.enrollment_file(financial)
        self.require(financial_proof == {"bytes": len(encoded), "sha256_hex": hashlib.sha256(encoded).hexdigest()},
                     "A8_EXACT_RETAINED_FINANCIAL_PREFIX")

        action = {"kind": "export_enrollment", "floor_height": height}
        previous_proof = None
        prior_attempt = None
        if native.exists():
            reports = []
            for attempt, _ in self.prior_attempts:
                response = attempt / "enrollment-export-response.json"
                if response.is_file():
                    report = self.read(response)
                    if report.get("ok"):
                        prior_attempt = attempt
                        reports.append(report)
                earlier = attempt / "enrollment-streams.json"
                if earlier.is_file():
                    proof = self.read(earlier)
                    self.require(previous_proof is None or proof == previous_proof,
                                 "A8_ONE_RETAINED_ENROLLMENT_STREAM_SET")
                    previous_proof = proof
            self.require(bool(reports) and all(row == reports[0] for row in reports),
                         "A8_NATIVE_PREFIX_REQUIRES_SAVED_EXACT_EXPORT_REPLY")
            result = reports[0]
        else:
            self.require(not transition.exists(), "A8_TRANSITION_REQUIRES_NATIVE_PREFIX")
            self.a7.save(self.output / "enrollment-export-request.json", action)
            result = self.api(0, "dpos_p5_control", timeout=90, action=action)
            self.a7.save(self.output / "enrollment-export-response.json", result)
        self.require(result.get("ok") and result["data"]["floor_height"] == height, "A8_NATIVE_STAGE_STREAM_EXPORT")
        row = result["data"]
        floor = self.read(self.service.role_home(0) / "engine/config/cec-native-authority.json")
        self.require(floor["height"] == height and floor["app_hash_hex"] == row["floor_state_hash_hex"],
                     "A8_HISTORICAL_EXPORT_CURRENT_PARENT_BINDING")
        transition_bytes = base64.b64decode(row["transition_b64"], validate=True)
        if not transition.exists():
            atomic_publication(transition, transition_bytes)
        transition_proof = self.enrollment_file(transition)
        self.require(transition_proof == {"bytes": len(transition_bytes),
                                         "sha256_hex": hashlib.sha256(transition_bytes).hexdigest()},
                     "A8_EXACT_RETAINED_ENTRY_TRANSITION")
        proof = {"floor_height":height, "floor_state_hash_hex":row["floor_state_hash_hex"],
                 "native":self.enrollment_file(native), "financial":financial_proof, "transition":transition_proof}
        self.require(previous_proof is None or proof == previous_proof, "A8_RETAINED_ENROLLMENT_STREAM_DIGESTS")
        self.a7.save(self.output / "enrollment-streams.json", proof)
        self.a7.save(self.output / "enrollment-floor.json", row)
        self.mark("initial_enrollment_streams", parent=height, native_bytes=proof["native"]["bytes"],
                  financial_bytes=proof["financial"]["bytes"], financial_completions=len(paths),
                  reused_from=prior_attempt.name if prior_attempt else None)
        return row

    def enrollment_file(self, path):
        metadata = path.lstat()
        self.require(path.is_file() and not path.is_symlink() and metadata.st_nlink == 1 and
                     metadata.st_uid == os.getuid() and metadata.st_mode & 0o7777 == 0o400,
                     "A8_IMMUTABLE_PRIVATE_ENROLLMENT_ARTIFACT")
        return {"bytes": metadata.st_size, "sha256_hex": self.a7.digest(path)}

    def stopped_export(self, name, index, expected=None, first_signature=None):
        home = self.service.role_home(index)
        projection = self.read(home / "engine/config/cec-native-authority.json")
        height = projection["height"]
        self.require(expected is None or height == expected, "A8_EXACT_STOPPED_PARENT")
        receipt = self.root / f"provision-{index}.stdout"
        output = self.exports / name
        command = [self.root / "bin/exporter", "--a8-live-membership", "--home", home / "engine",
                   "--guard-dir", home / "guard", "--output", output, "--height", str(height),
                   "--run-id", self.network["run_id"], "--genesis-sha256", self.prepared["genesis_sha256"],
                   "--config-hash", self.public["config_hash_hex"], "--profile-hash", self.pin_profile(),
                   "--native-config-sha256", self.a7.digest(home / "engine/config/config.toml"),
                   "--provision-receipt", receipt, "--provision-receipt-sha256", self.a7.digest(receipt),
                   "--a8-authorization-sha256", self.prepared["permit_sha256"],
                   "--a8-source-commit", self.selection["source_commit"]]
        if first_signature is not None:
            command += ["--a8-first-signature-height", str(first_signature)]
        started = time.monotonic()
        self.owned.finite("export-" + name, command, 300)
        report = self.read(output / "export.json")
        self.export_reports[name] = report
        floor = report["floor"]["parent"]
        self.require(floor["height"] == height and floor["block_hash_hex"] == projection["block_hash_hex"] and
                     floor["app_hash_hex"] == projection["app_hash_hex"], "A8_STOPPED_NATIVE_FLOOR_BINDING")
        self.mark("stopped_native_export", capture=name, role=index, height=height,
                  report_sha256=self.a7.digest(output / "export.json"), seconds=time.monotonic() - started)
        return floor, report

    def transfer(self, source, target, capture):
        source_home = self.service.role_home(source)
        target_home = self.service.role_home(target)
        custody = [target_home / "engine/config/priv_validator_key.json",
                   target_home / "engine/config/node_key.json",
                   target_home / "engine/data/priv_validator_state.json",
                   target_home / "guard/journal.bin"]
        before = [self.a7.digest(path) for path in custody]
        started = time.monotonic()
        transfer_public_databases(source_home / "engine/data", target_home / "engine/data",
                                  self.export_reports[capture]["public_native_databases"])
        self.require(before == [self.a7.digest(path) for path in custody], "A8_NATIVE_CUSTODY_NOT_SHARED")
        self.mark("authenticated_public_native_transfer", source=source, target=target, capture=capture,
                  seconds=time.monotonic() - started)

    def bind_member(self, index):
        command = self.guard_command(self.root, "bind", index, self.public, self.selection, self.network,
                                     self.prepared["genesis_sha256"], self.prepared["permit_sha256"])
        self.owned.finite(f"bind-member-{index}", command, 45)

    def check_follow_on(self, first, index, active, excluded=None):
        self.observe_height(first + 1, active)
        _, reply = self.rpc(1, f"/block?height={first + 1}")
        last = reply["block"]["last_commit"]
        members = self.native_set(first)
        powers = {hashlib.sha256(bytes.fromhex(key)).digest()[:20].hex().upper(): value
                  for key, value in members.items()}
        own = self.key(index)
        own_address = hashlib.sha256(bytes.fromhex(own)).digest()[:20].hex().upper()
        signers = [s["validator_address"] for s in last["signatures"] if s["block_id_flag"] == 2 and s["signature"]]
        power, total = members[own], sum(members.values())
        signed = sum(powers[address] for address in set(signers))
        self.require(int(last["height"]) == first and own_address in signers and len(signers) == len(set(signers)) and
                     3 * (total - power) <= 2 * total and 3 * signed > 2 * total,
                     "A8_ACTUAL_NECESSARY_SIGNED_FOLLOW_ON")
        previous_power = None
        if excluded is not None:
            prior = self.native_set(first - 1)
            previous_power = prior.get(self.key(excluded))
            self.require(previous_power and self.key(excluded) not in members, "A8_EXACT_PREDECESSOR_EXCLUSION")
        self.capture(first + 1, 1)
        self.mark("necessary_native_signature", role=index, excluded_role=excluded, height=first,
                  follow_on=first+1, excluded_previous_power=previous_power, power=power,
                  signed_power=signed, total_power=total, block_id=last["block_id"])

    def predecessor_refusal(self, effective, floor, *, attempt=None, generation=None):
        parent = floor["parent"]
        label = f"engine-create-{SUCCESSOR}-{generation or self.generations[SUCCESSOR]}"
        events = []
        for stream in ("stdout", "stderr"):
            events.extend(self.a7.b07.events((attempt or self.output) / (label + "." + stream)))
        records = [row for row in events if row.get("_msg") == "CEC_A8_PREDECESSOR_SIGNING_REFUSED"]
        self.require(len(records) == 1, "A8_GUARD_PREDECESSOR_EXCLUSION_RECEIPT")
        receipt = records[0]
        self.require(receipt["effective_height"] == effective and receipt["parent_height"] == parent["height"] and
                     receipt["predecessor_key"] == self.key(ENTRANT) and receipt["successor_key"] == self.key(SUCCESSOR) and
                     receipt["parent_block_hash"] == parent["block_hash_hex"] and
                     receipt["parent_part_set_total"] == parent["part_set_total"] and
                     receipt["parent_part_set_hash"] == parent["part_set_hash_hex"] and
                     receipt["parent_validators_hash"] == floor["current_validators_hash_hex"] and
                     receipt["effective_validators_hash"] == parent["next_validators_hash_hex"],
                     "A8_GUARD_EXCLUSION_FLOOR_AND_ROLE_BINDING")
        self.mark("predecessor_signing_refused", receipt=receipt)

    def verify_final_cut(self, signed_height, replay, mapping, rotation, stopped_floor):
        final = signed_height - 1
        history = self.root / "history"
        observed = replay["current"]
        following = self.read(history / f"block-{signed_height}.json")["result"]
        header = following["block"]["header"]
        state = observed["state_hash"]
        self.require(observed["state_height"] == final and observed["anchor_height"] == signed_height and
                     observed["anchor_hash"] == following["block_id"]["hash"].lower() == stopped_floor["block_hash_hex"] and
                     state == header["app_hash"].lower(), "A8_INDEPENDENT_FINAL_NATIVE_STATE")
        sets = []
        for name, h in (("anchor", signed_height), ("emitted", signed_height + 1)):
            rows = self.read(history / f"validators-{h}.json")["result"]["validators"]
            power = {base64.b64decode(row["pub_key"]["value"], validate=True).hex():
                     int(row["voting_power"]) for row in rows}
            verified = observed["staking_authorities"][name]
            checked = {row["consensus_key_hex"]: int(row["power"]) for row in verified["powers"]}
            self.require(verified["queried_height"] == str(h) and checked == power,
                         "A8_INDEPENDENT_NEXT_NATIVE_AUTHORITIES")
            sets.append(power)
        current = sets[0]
        signed_header = self.read(history / f"commit-{signed_height}.json")["result"]["signed_header"]
        self.require(signed_header["header"] == header and signed_header["commit"]["block_id"] == following["block_id"],
                     "A8_FINAL_SIGNED_FULL_BLOCK_ID")
        signed = [s["validator_address"] for s in signed_header["commit"]["signatures"]
                  if s["block_id_flag"] == 2 and s["signature"]]
        roles = {}
        previous = following["block"]["last_commit"]["block_id"]
        for role in ORIGINALS + (SUCCESSOR,):
            key = self.key(role)
            address = hashlib.sha256(bytes.fromhex(key)).digest()[:20].hex().upper()
            if address not in signed:
                continue
            rows, _ = self.a7.s11.journal(self.service.role_home(role) / "guard/journal.bin")
            record = [row["data"] for row in rows
                      if row["kind"] == "OPERATIONAL_AUTHORITY" and row["data"]["floor"]["height"] == final]
            self.require(len(record) == 1 and record[0]["key_hex"] == key, "A8_FINAL_ACTUAL_SIGNER_GUARD_RECORD")
            floor = record[0]["floor"]
            self.require(floor["app_hash_hex"] == state and floor["block_hash_hex"] == previous["hash"].lower() and
                         floor["part_set_total"] == previous["parts"]["total"] and
                         floor["part_set_hash_hex"] == previous["parts"]["hash"].lower() and
                         floor["next_validators_hash_hex"] == header["validators_hash"].lower(),
                         "A8_FINAL_GUARD_STATE_AND_FULL_PARENT_BLOCK_ID")
            roles[role] = {"power": current[key], "floor": floor}
        total = sum(current.values())
        signed_power = sum(r["power"] for r in roles.values())
        self.require(SUCCESSOR in roles and len(roles) == len(signed) == len(set(signed)) and 3 * signed_power > 2 * total,
                     "A8_FINAL_SIGNED_WEIGHT_AND_GUARD_QUORUM")
        membership = replay["accounting"]["membership"]
        self.require(membership["financial_mapping"] == mapping and membership["slot"] == ENTRANT and
                     membership["rotation"]["effective_height"] == rotation,
                     "A8_INDEPENDENT_STABLE_SLOT_AND_ROTATION")
        completed, directory = list(self.completed_handovers())[-1]
        record = directory / "transition.json"
        installed = self.read(record)["target_authority_hex"]
        last_status = [row for row in self.events if row["event"] == "observed_financial_states_before_stop"][-1]
        self.require(all(r["financial_authority_hex"] == installed for r in last_status["states"]),
                     "A8_LAST_INSTALLED_FINANCIAL_AUTHORITY_AGREES")
        required = membership["next_financial_authority_hex"]
        self.mark("final_successor_and_financial_reconciliation", height=final, successor_key=self.key(SUCCESSOR),
                  signers=roles, signed_power=signed_power, total_power=total, mapping=mapping,
                  last_installed_transition=completed["transition"], last_installed_authority=installed,
                  due_authority=required if required != installed else None, replay=replay)

    def confirm_handover(self, old_count, new_count, height):
        rows = []
        for event, directory in self.completed_handovers():
            record = directory / "completion.json"
            summary = self.read(record)
            if summary["target_effective_height"] == height:
                rows.append(event)
        self.require(len(rows) == 1 and rows[0]["old"] == list(range(old_count)) and
                     rows[0]["target"] == list(range(new_count)), "A8_EXACT_CURRENT_FINANCIAL_HANDOVER")

    def financial_mapping(self, role=0, *, floor=None):
        projection = self.read(self.service.role_home(role) / "engine/config/cec-native-authority.json")
        if floor is not None:
            self.require(all(projection[key] == floor[key] for key in ("height", "block_hash_hex", "app_hash_hex")),
                         "A8_RETAINED_FINANCIAL_MAPPING_FLOOR")
        rows = projection["financial_mapping"]
        selected = self.read(self.root / "controls/membership.json")
        self.require(len(rows) == 5 and rows[ENTRANT] == {"pool_hex": selected["pool_hex"], "key_hex": selected["financial_key_hex"]},
                     "A8_STABLE_APPENDED_FINANCIAL_SLOT")
        return rows

    def observe_financial_results(self, active):
        statuses = [self.financial_status(index) for index in active]
        self.require(all(statuses), "A8_FINAL_FINANCIAL_STATES")
        self.mark("observed_financial_states_before_stop", roles=list(active), states=statuses)

    def original_artifacts(self, role, tx):
        artifacts = []
        for kind in ("payment", "reservation_certificate"):
            reply = self.api(role, "get_artifact", tx_id_hex=tx, kind=kind)
            self.require(reply.get("ok") and reply["data"]["tx_id_hex"] == tx and reply["data"]["kind"] == kind,
                         "A8_CARRIED_ARTIFACT_NOT_FOUND")
            artifacts.append(reply["data"]["artifact_b64"])
        return base64.b64decode(artifacts[0], validate=True), artifacts[1]

    def refuse_crossed_reserve(self, role, tx, payment, reserve):
        crossed = bytearray(base64.b64decode(reserve, validate=True))
        crossed[-1] ^= 1
        reply = self.api(role, "continue_reserved_payment", payment_b64=base64.b64encode(payment).decode(),
                         reserve_b64=base64.b64encode(crossed).decode(), check_only=False)
        self.require(not reply.get("ok") and reply.get("code") == "RECOVERY_GUARDED",
                     "A8_WRONG_IMPORTED_RESERVE_REFUSED")
        self.require(self.original_artifacts(role, tx) == (payment, reserve),
                     "A8_WRONG_RESERVE_ORIGINAL_PRESERVED")
        self.mark("crossed_reserve_refused", role=role, transaction=tx, code=reply["code"])

    def exact_receipt_at(self, height, payment, reserve):
        _, result = self.rpc(1, f"/block?height={height}")
        matches = []
        for entry in result["block"]["data"]["txs"] or []:
            raw = base64.b64decode(entry, validate=True)
            if len(raw) < 8 or struct.unpack_from("<I", raw)[0] != len(raw) - 4:
                continue
            fields = receipt_fields(raw[4:])
            if fields is not None and fields[0] == payment:
                matches.append(fields)
        self.require(len(matches) == 1 and matches[0][1] == reserve and matches[0][2],
                     "A8_COMMITTED_ORIGINAL_RESERVATION_LINEAGE")
        self.mark("original_receipt_committed", height=height, reserve_sha256=self.sha256(reserve))

    def retained_reservation(self):
        checked = self.read(self.root / "owner-deposit-candidate.json")
        source = self.root / "owner-deposit-reserve-recovery.json"
        if not source.is_file():
            source = self.root / "owner-deposit-submission.json"
        retained = self.read(source)
        tx = retained["transaction"]
        submission = retained["submission"]
        self.require(all(retained[key] == checked[key] for key in ("plan", "transaction", "candidate_sha256"))
                     and submission["status"] == "RESERVED_NOT_PUBLISHED" and submission["tx_id_hex"] == tx,
                     "A8_REOPENED_EXACT_PROTECTED_RESERVATION")
        original_events = [row for attempt, _ in self.prior_attempts
                           for log in sorted(attempt.glob("node-0-*.events.jsonl"))
                           for row in self.a7.b07.events(log) if row.get("tx_id_hex") == tx]
        self.require(any(row["stage"] == "RESERVE" and row["outcome"] == "SUCCESS" and
                         row["verified_votes"] >= row["quorum"] and row["peer_index"] is None
                         for row in original_events)
                     and not any(row["stage"] == "PUBLISH" for row in original_events),
                     "A8_RETAINED_RESERVE_WITH_NO_PUBLISH_DISPATCH")
        original = {"transaction": tx, "candidate_sha256": retained["candidate_sha256"],
                    "submission": submission["status"]}
        return original, submission

    def check_reservation_held(self, tx):
        def known_duty():
            reply = self.api(0, "dpos_p5_control", action={"kind": "candidate_status", "tx_id_hex": tx})
            if not reply.get("ok"):
                self.require(reply.get("code") in {"NOT_READY", "FAST_PATH_DISABLED"},
                             "A8_HELD_DUTY_QUERY_REFUSED")
                return None
            return reply["data"]

        duty = self.wait(known_duty, "A8_CURRENT_RESERVATION_DUTY", 45)
        payment = self.api(0, "get_payment_status", tx_id_hex=tx)
        absent_receipt = self.api(0, "get_artifact", tx_id_hex=tx, kind="receipt")
        self.require(duty["tx_id_hex"] == tx and duty["historical_duty"] and duty["payment_known"]
                     and duty["fact_known"] and duty["restriction_count"] > 0 and
                     payment.get("ok") and payment["data"]["tx_id_hex"] == tx and
                     payment["data"]["status"] == "PENDING_UNKNOWN" and
                     payment["data"]["receipt_b64"] is None and payment["data"]["checkpoint_height"] is None and
                     not absent_receipt.get("ok") and absent_receipt.get("code") == "NOT_FOUND",
                     "A8_PROTECTED_DUTY_HELD_BEFORE_PUBLISH")
        self.mark("owner_reserved_locked_duty", transaction=tx, duty=duty)

    def reconcile_refused_reservation(self):
        checked = self.read(self.root / "owner-deposit-candidate.json")
        intent = self.read(self.root / "owner-deposit-intent.json")
        original = self.read(self.root / "owner-deposit-submission.json")
        tx = checked["transaction"]
        self.require(intent["op"] == "deposit" and intent["admission"] == {"policy": "no_expiration"} and
                     original["transaction"] == tx and original["candidate_sha256"] == checked["candidate_sha256"] and
                     original["submission"] == {"status": "DEFERRED", "observation": "NATIVE_ERROR_REPLY",
                                                 "api_code": "UNAVAILABLE"},
                     "A8_EXACT_PREVIOUS_RESERVE_REFUSAL")
        historical = []
        for log in sorted(self.previous.glob("node-0-*.events.jsonl")):
            historical.extend(row for row in self.a7.b07.events(log)
                              if row.get("stage") == "RESERVE" and row.get("tx_id_hex") == tx)
        refused = [row for row in historical if row["code"] == "CAPACITY_EXHAUSTED"]
        self.require(sorted(row["peer_index"] for row in refused) == list(ORIGINALS) and
                     all(row["verified_votes"] == 0 for row in historical) and
                     any(row["code"] == "UNAVAILABLE" and row["outcome"] == "EXHAUSTED" for row in historical),
                     "A8_ALL_HISTORICAL_RESERVATIONS_REFUSED_BEFORE_VOTES")
        for role in ORIGINALS:
            stopped = [row for log in sorted(self.previous.glob(f"node-{role}-*.stdout"))
                       for row in self.a7.b07.events(log) if row.get("event") == "APPLICATION_STOPPED"]
            self.require(len(stopped) == 1 and stopped[0]["application_signing_barrier"] and
                         stopped[0]["reserve_count"] == 4, "A8_STOPPED_ORIGINAL_RESERVE_COUNTS")

        def observed():
            records = []
            for role in ORIGINALS:
                reply = self.api(role, "dpos_p5_control", action={"kind": "candidate_status", "tx_id_hex": tx})
                if not reply.get("ok"):
                    self.require(reply.get("code") in {"NOT_READY", "FAST_PATH_DISABLED"},
                                 "A8_CURRENT_DUTY_QUERY_REFUSED")
                    return None
                status = reply["data"]
                self.require(status["tx_id_hex"] == tx and status["historical_duty"] is False and
                             status["payment_known"] is False and status["fact_known"] is False and
                             status["restriction_count"] == 0, "A8_SAME_ORIGINAL_HAS_NO_PRIOR_NATIVE_DUTY")
                health = self.api(role, "get_health")
                self.require(health.get("ok") and health["data"]["reserve_count"] == 4,
                             "A8_CURRENT_ORIGINAL_RESERVE_COUNTS")
                records.append({"role": role, "status": status, "reserve_count": health["data"]["reserve_count"]})
            cuts = {(row["status"]["checked_height"], row["status"]["checked_state_hash_hex"]) for row in records}
            return records if len(cuts) == 1 else None

        audited = self.wait(observed, "A8_AUTHENTICATED_FOUR_WRITER_ZERO_EFFECT", 65)
        self.mark("same_reserve_recovery_authorized", previous=self.previous.name, transaction=tx,
                  candidate_sha256=checked["candidate_sha256"], current_writers=audited,
                  stopped_refused_roles=[row["peer_index"] for row in refused])
        return checked

    def owner_command(self, phase, active, minimum_height=10, stopped_height=None, **terms):
        if stopped_height is None:
            self.wait(lambda: self.common_financial_cut(active, 0), "A8_CURRENT_OWNER_CUT", 150)
            self.wait(lambda: self.tip(active) >= minimum_height + 1, "A8_OWNER_SIGNED_FOLLOW_ON",
                      45 + max(0, minimum_height - self.tip(active)) * 12)
            signed_height = self.tip(active)
            self.capture(signed_height, 0)
            pin = self.independent_pin(signed_height, 1)
            def while_live():
                self.join_financial_cut(active, 0)
        else:
            signed_height = stopped_height
            pin = self.stopped_pin(signed_height)
            while_live = None
        owner = self.root / "bin/archive"
        def fact(path):
            return {"path": str(path), "sha256_hex": self.a7.digest(path)}
        return self.a7.owner_phase(self.owned, self.root, {
            "phase": phase, "engine_genesis": str(self.root / "v0/engine/config/genesis.json"),
            "engine_genesis_sha256_hex": self.prepared["genesis_sha256"], "config_hash_hex": self.public["config_hash_hex"],
            "profile_directory": str(self.root / "profile"), "history_helper": str(self.root / "bin/helper"),
            "archive_worker": fact(owner), "authorization": fact(self.root / "authorization.json"),
            "api_address": self.nodes[0]["api"], "history_pin": fact(pin), "history_height": signed_height - 1, **terms,
        }, while_live, executable=self.owner)

    def complete_stopped_history(self, name, height):
        # Previously observed RPC tip commits can be the seen commit, while
        # its signed successor supplies the canonical LastCommit. Preserve the
        # original observation and join its full header and BlockID.
        prior_tip = self.service.captured
        for h in range(max(1, prior_tip), height + 2):
            kinds = ("block", "commit", "validators") if h <= height else ("validators",)
            for kind in kinds:
                file = f"{kind}-{h}.json"
                dest = self.root / "history" / file
                source = self.exports / name / file
                if not dest.exists():
                    self.a7.put(dest, source.read_bytes())
                    continue
                prior = self.read(dest)["result"]
                checked = self.read(source)["result"]
                if kind == "commit" and not (prior.get("canonical") and checked.get("canonical")):
                    prior, checked = [row["signed_header"] for row in (prior, checked)]
                    self.require(prior["header"] == checked["header"] and
                                 prior["commit"]["block_id"] == checked["commit"]["block_id"],
                                 "A8_SEEN_AND_CANONICAL_COMMIT_FLOOR_AGREEMENT")
                else:
                    self.require(prior == checked, "A8_LIVE_AND_STOPPED_HISTORY_AGREEMENT")
        self.service.captured = max(height, prior_tip)

    def stopped_pin(self, height):
        history = self.root / "history"
        block = self.read(history / f"block-{height}.json")["result"]
        permit = self.read(self.root / "authorization.json")
        path = self.output / f"stopped-header-{height}.json"
        self.a7.save(path, {"schema": "cec-s07-independent-header-pin-v1",
                            "header_height": height, "header_hash": block["block_id"]["hash"].lower(),
                            "chain_id": self.public["chain_id"], "engine_genesis_sha256": self.prepared["genesis_sha256"],
                            "cec_genesis_hash": permit["genesis_hash_hex"], "descriptor": permit["descriptor_id_hex"],
                            "config_hash": permit["config_hash_hex"], "local_profile": self.pin_profile()})
        return path

    def restart_successor(self, active):
        previous_pid = self.engines[SUCCESSOR].pid
        old = self.stop((SUCCESSOR,))[SUCCESSOR]
        financial = self.service.role_home(ENTRANT) / "writer/identity/cec-continuity.bin"
        size = financial.stat().st_size
        expected = prefix_hash(financial, size)
        native = self.service.role_home(SUCCESSOR) / "guard/journal.bin"
        self.wait(lambda: self.tip(ORIGINALS) >= old["floor_height"], "A8_SUCCESSOR_STOPPED_FLOOR_SHARED", 60)
        head = self.tip(ORIGINALS)
        self.capture(head, 0)
        members = self.native_set(head + 1)
        power, total = members[self.key(SUCCESSOR)], sum(members.values())
        self.require(3 * (total - power) <= 2 * total, "A8_RESTART_PLANNED_SAFE_STALL")
        self.launch((SUCCESSOR,))
        height = max(head, old["highest_private_height"]) + 1
        self.check_follow_on(height, SUCCESSOR, active)
        self.require(previous_pid != self.engines[SUCCESSOR].pid and prefix_hash(financial, size) == expected and
                     prefix_hash(native, old["journal_bytes"]) == old["journal_sha256"],
                     "A8_SAME_PRIVATE_SUBSEQUENT_CUSTODY")
        self.mark("used_successor_reopened", previous_pid=previous_pid, new_pid=self.engines[SUCCESSOR].pid,
                  previous_private_height=old["highest_private_height"], new_signature_height=height)
        return height


def receipt_fields(raw):
    fields = []
    offset = 0
    for _ in range(3):
        if offset + 4 > len(raw):
            return None
        size = struct.unpack_from("<I", raw, offset)[0]
        start = offset + 4
        offset = start + size
        if offset > len(raw):
            return None
        fields.append(raw[start:offset])
    return fields if offset == len(raw) else None


def prefix_hash(path, size):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        remaining = size
        while remaining:
            data = file.read(min(remaining, 1024 * 1024))
            if not data:
                raise ValueError("A8_MISSING_PRIVATE_PREFIX")
            digest.update(data)
            remaining -= len(data)
    return digest.hexdigest()


def atomic_publication(path, content, mode=0o400):
    """Create the immutable input once. The parent was privately provisioned."""
    with path.open("xb") as file:
        file.write(content)
        file.flush()
        os.fchmod(file.fileno(), mode)
        os.fsync(file.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def financial_prefix(completions, capacity=64 * 1024 * 1024):
    result = bytearray(FINANCIAL_HEADER)
    for path in completions:
        size = path.stat().st_size
        if not 0 < size <= capacity or len(result) + 4 + size > capacity:
            raise ValueError("A8_FINANCIAL_COMPLETION_BOUNDS")
        raw = path.read_bytes()
        if len(raw) != size:
            raise ValueError("A8_FINANCIAL_COMPLETION_CHANGED")
        result.extend(struct.pack("<I", size))
        result.extend(raw)
    return bytes(result)


def public_db_files(path):
    files = {}
    for file in sorted(path.iterdir()):
        metadata = file.lstat()
        if file.is_symlink() or not file.is_file() or metadata.st_nlink != 1:
            raise ValueError("A8_PUBLIC_NATIVE_DB_FILE_GEOMETRY")
        with file.open("rb") as handle:
            sha = hashlib.file_digest(handle, "sha256").hexdigest()
        files[file.name] = {"sha256": sha, "bytes": metadata.st_size, "mode": metadata.st_mode & 0o7777}
    return files


def transfer_public_databases(source, target, inventory):
    for name in ("blockstore.db", "state.db"):
        if name not in inventory or not inventory[name]:
            raise ValueError("A8_PUBLIC_NATIVE_DATABASE_INVENTORY")
        original, copied = source / name, target / name
        if original.is_symlink() or not original.is_dir() or copied.exists():
            raise ValueError("A8_PUBLIC_NATIVE_DATABASE_DESTINATION")
        for file in original.iterdir():
            if file.is_symlink():
                raise ValueError("A8_PUBLIC_NATIVE_DATABASE_NO_SYMLINK")
        shutil.copytree(original, copied)
        if public_db_files(copied) != inventory[name]:
            raise ValueError("A8_PUBLIC_NATIVE_DATABASE_READBACK")
        for file in copied.iterdir():
            with file.open("rb") as handle:
                os.fsync(handle.fileno())
        for directory in (copied, target):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
