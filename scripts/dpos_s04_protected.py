"""One already-reserved protected Deposit under finite ordinary Transfer load."""

import base64
from datetime import datetime, timezone
import hashlib
import json
import struct
import time

CAPACITY_FIXTURE = "dpos_s02_fee_fixture::s04_capacity::phase"
CAPACITY_RESULT = "S04_CAPACITY_RESULT "


def wall_ns(timestamp):
    seconds, _, fraction = timestamp.removesuffix("Z").partition(".")
    if not timestamp.endswith("Z") or len(fraction) > 9:
        raise ValueError("S04_W4_COMET_CLOCK")
    whole = datetime.fromisoformat(seconds).replace(tzinfo=timezone.utc)
    return int(whole.timestamp()) * 10**9 + int(fraction.ljust(9, "0"))


def measure_native_overlap(output, inclusion, attempts, *, transaction, block_hash, next_app_hash,
                           generation=1, roles=(0, 1, 2, 3)):
    """Join exact submitted candidates to v0's observed native application and Reserve refusal events."""
    by_id = {row["tx_id_hex"]: row for row in attempts.values()}
    if len(by_id) != len(attempts) or transaction in by_id:
        raise ValueError("S04_W4_DISTINCT_OPTIONAL_ORIGINS")
    events = {tx: [] for tx in (*by_id, transaction)}
    node_path = output / f"node-0-{generation}.events.jsonl"
    process_id = None
    with node_path.open() as stream:
        for seq, line in enumerate(stream, start=1):
            if not line.endswith("\n"):
                break
            row = json.loads(line)
            if process_id is None:
                process_id = row["process_id"]
            if (row["schema"] != "cec-bench-node-events-v1" or row["clock"] != "CLOCK_MONOTONIC" or
                    row["sequence"] != seq or row["process_id"] != process_id):
                raise ValueError("S04_W4_NODE_EVENT_LINEAGE")
            if row["tx_id_hex"] in events:
                events[row["tx_id_hex"]].append(row)

    native = {}
    names = {"finalizing commit of block", "finalized block", "committed state"}
    engine_path = output / f"engine-create-0-{generation}.stdout"
    with engine_path.open() as stream:
        for line in stream:
            if not line.endswith("\n"):
                break
            row = json.loads(line)
            name = row.get("_msg")
            if row.get("height") != inclusion or name not in names:
                continue
            if name in native:
                raise ValueError("S04_W4_AMBIGUOUS_NATIVE_FINALIZATION")
            native[name] = row
    if (native.keys() != names or native["finalizing commit of block"]["hash"].lower() != block_hash.lower() or
            native["finalized block"]["block_app_hash"].lower() != next_app_hash.lower() or
            native["committed state"]["block_app_hash"] != native["finalizing commit of block"]["root"]):
        raise ValueError("S04_W4_NATIVE_APPLICATION_LINEAGE")
    start = wall_ns(native["finalizing commit of block"]["ts"])
    finished = wall_ns(native["finalized block"]["ts"])
    committed = wall_ns(native["committed state"]["ts"])
    if not start < finished <= committed:
        raise ValueError("S04_W4_NATIVE_APPLICATION_ORDER")

    bounds, validation, refusals = [], {}, {}
    for tx, attempt in by_id.items():
        rows = events[tx]
        received = [r for r in rows if r["stage"] == "ADMISSION_REQUEST" and r["origin"] == "LOCAL"]
        decided = [r for r in rows if r["stage"] == "ADMISSION"]
        if (attempt["observation"] != "NATIVE_REPLY" or len(received) != 1 or len(decided) != 1 or
                attempt.get("code") != decided[0]["code"] or
                not received[0]["monotonic_ns"] <= decided[0]["monotonic_ns"]):
            continue
        low = attempt["began_unix_ns"] - received[0]["monotonic_ns"]
        high = attempt["ended_unix_ns"] - decided[0]["monotonic_ns"]
        if low > high:
            raise ValueError("S04_W4_HOST_CLOCK_BOUNDS")
        bounds.append((low, high))
        verify = [r for r in rows if r["stage"] == "VERIFICATION" and r["origin"] == "VALIDATION"]
        if len(verify) == 2 and [r["outcome"] for r in verify] == ["STARTED", "SUCCESS"]:
            begin, end = [r["monotonic_ns"] for r in verify]
            if received[0]["monotonic_ns"] <= begin < end <= decided[0]["monotonic_ns"]:
                validation[tx] = (begin, end, decided[0]["origin"])

        reserve = [r for r in rows if r["stage"] == "RESERVE"]
        exhausted = [r for r in reserve if r["origin"] == "COLLECTOR" and r["outcome"] == "EXHAUSTED"]
        if (attempt.get("status") == "PENDING_UNKNOWN" and exhausted and
                not any(r["stage"] in {"PUBLISH", "RECEIPT_RETENTION"} for r in rows) and
                all(r["verified_votes"] == 0 for r in reserve)):
            round_id = exhausted[-1]["attempt"]
            final_peers = [r for r in reserve if r["attempt"] == round_id and r["peer_index"] is not None]
            if (exhausted[-1]["code"] == "UNAVAILABLE" and len(final_peers) == len(roles) and
                    {r["peer_index"] for r in final_peers} == set(roles) and
                    all(r["outcome"] == "ERROR" and r["code"] == "CAPACITY_EXHAUSTED" for r in final_peers)):
                refusals[attempt["index"]] = {"tx_id_hex": tx, "exhausted_rounds": len(exhausted),
                                               "last_round": round_id, "zero_vote_writers": sorted(roles),
                                               "code": "CAPACITY_EXHAUSTED"}

    if not bounds:
        raise ValueError("S04_W4_NO_NATIVE_CLOCK_BRACKETS")
    low, high = max(bound[0] for bound in bounds), min(bound[1] for bound in bounds)
    if low > high:
        raise ValueError("S04_W4_NATIVE_CLOCK_INTERSECTION")
    retained = [r["monotonic_ns"] for r in events[transaction] if r["stage"] == "RECEIPT_RETENTION"
                and r["origin"] == "LOCAL" and r["outcome"] == "SUCCESS"]
    if not retained or min(retained) + high >= start:
        raise ValueError("S04_W4_PROTECTED_RECEIPT_BEFORE_NATIVE_APPLICATION")
    overlap = []
    for tx, (begin, end, origin) in validation.items():
        guaranteed_begin = begin + high
        guaranteed_end = end + low
        shared = min(finished, guaranteed_end) - max(start, guaranteed_begin)
        if shared > 0 and guaranteed_begin <= committed <= guaranteed_end:
            row = by_id[tx]
            overlap.append({"index": row["index"], "tx_id_hex": tx, "candidate_bytes": row["candidate_bytes"],
                            "candidate_work": row["candidate_work"], "verified_monotonic_begin_ns": begin,
                            "verified_monotonic_end_ns": end, "guaranteed_active_begin_unix_ns": guaranteed_begin,
                            "guaranteed_active_end_unix_ns": guaranteed_end,
                            "minimum_finalize_overlap_ns": shared, "active_at_committed_state": True,
                            "admission_code": row.get("code"), "admission_origin": origin})
    return {"role": 0, "generation": generation, "node_pid": process_id, "height": inclusion,
            "block_hash": block_hash, "next_app_hash": next_app_hash, "transaction": transaction,
            "clock_pairs": len(bounds), "unix_minus_monotonic_ns": [low, high],
            "protected_receipt_retained_monotonic_ns": min(retained),
            "application_finalize_start_unix_ns": start, "application_finalize_completed_unix_ns": finished,
            "application_committed_unix_ns": committed, "proof_overlap": overlap, "zero_vote_refusals": refusals}


def optional_writer_absence(live, tx, roles):
    """Return each owning current writer's absence facts without reissuing an original."""
    cuts = []
    for role in roles:
        duty = live.api(role, "dpos_p5_control", action={"kind": "candidate_status", "tx_id_hex": tx})
        fact = duty.get("data") or {}
        if (not duty.get("ok") or fact["tx_id_hex"] != tx or fact["historical_duty"] or fact["payment_known"] or
                fact["fact_known"] or fact["restriction_count"] != 0):
            return None
        artifacts = {kind: live.api(role, "get_artifact", tx_id_hex=tx, kind=kind)
                     for kind in ("payment", "reservation_certificate", "receipt")}
        if not all(not reply.get("ok") and reply.get("code") == "NOT_FOUND" for reply in artifacts.values()):
            return None
        cuts.append({"role": role, "duty": fact, "artifact_codes": {kind: "NOT_FOUND" for kind in artifacts}})
    if len({(row["duty"]["checked_height"], row["duty"]["checked_state_hash_hex"]) for row in cuts}) != 1:
        return None
    return cuts


def run_deposit(live, s02, load_start=16, load_count=16):
    a7, a8 = s02.a7, s02.a8
    need, read = s02.need, s02.read
    roles = a8.ORIGINALS
    root = live.root
    prepared = live.fee("s04-load-prepare", load_start=load_start, load_count=load_count,
                        **live.history_inputs())["candidates"]
    candidates = {row["index"]: row for row in prepared}
    need(set(candidates) == set(range(load_start, load_start + load_count)) and
         len({row["tx_id_hex"] for row in candidates.values()}) == load_count, "S04_W4_PREPARED_TRANSFERS")

    def fact(path):
        return {"path": str(path), "sha256_hex": s02.digest(path)}

    def owner(phase, callback=None, **fields):
        return a7.owner_phase(live.owned, root, {
            **live.history_inputs(), "phase": phase, "api_address": live.nodes[0]["api"],
            "archive_worker": fact(root / "bin/archive"), **fields,
        }, callback, executable=live.owner)

    def join():
        live.monitor()
        live.join_financial_cut(roles, 0)

    live.wait(lambda: live.common_financial_cut(roles, 0), "S04_W4_INITIAL_CUT", 180)
    source = read(root / "owner-genesis-membership.json")["commitment_hex"]
    pool = live.public["nodes"][0]["pool_hex"]
    deposit = {"op": "deposit", "admission": {"policy": "no_expiration"}, "fee": 0,
               "pool": pool, "role": "delegation", "principal_atoms": 25, "source": source}
    original = owner("reserve", join, deposit=deposit)
    submission = read(root / "owner-deposit-submission.json")["submission"]
    tx = original["transaction"]
    reserve_b64 = submission["reserve_b64"] if submission["status"] == "RESERVED_NOT_PUBLISHED" else None
    need(original["submission"] == "RESERVED_NOT_PUBLISHED" and reserve_b64 and
         submission["tx_id_hex"] == tx, "S04_W4_EXACT_RESERVE_REQUIRED")

    def artifact(kind):
        reply = live.api(0, "get_artifact", tx_id_hex=tx, kind=kind)
        need(reply.get("ok") and reply["data"]["tx_id_hex"] == tx and reply["data"]["kind"] == kind,
             "S04_W4_EXACT_RETAINED_ARTIFACT")
        return reply["data"]["artifact_b64"]

    payment_b64 = artifact("payment")
    payment = base64.b64decode(payment_b64, validate=True)
    reserve = base64.b64decode(reserve_b64, validate=True)
    need(hashlib.sha256(payment).hexdigest() == original["candidate_sha256"] and
         artifact("reservation_certificate") == reserve_b64, "S04_W4_ORIGINAL_ARTIFACTS")

    def held():
        financial = live.financial_status(0)
        reply = live.api(0, "dpos_p5_control", action={"kind": "candidate_status", "tx_id_hex": tx})
        if financial is None or not reply.get("ok"):
            join()
            return None
        duty = reply["data"]
        payment_status = live.api(0, "get_payment_status", tx_id_hex=tx)["data"]
        need(duty["tx_id_hex"] == tx and duty["historical_duty"] and duty["payment_known"] and
             duty["fact_known"] and duty["restriction_count"] > 0 and
             payment_status["tx_id_hex"] == tx and payment_status["status"] == "PENDING_UNKNOWN" and
             payment_status["receipt_b64"] is None and payment_status["checkpoint_height"] is None,
             "S04_W4_DURABLY_HELD_BEFORE_PRESSURE")
        return duty, financial

    duty, prior = live.wait(held, "S04_W4_HELD_WRITER_DUTY", 60)
    held_height = live.tip((0,))
    live.mark("protected_original_held", transaction=tx, candidate_sha256=original["candidate_sha256"],
              reserve_sha256=hashlib.sha256(reserve).hexdigest(), height=held_height, duty=duty,
              completed_handovers=prior["completed_handovers"], reserved_journal_bytes=prior["reserved_journal_bytes"])

    settings = read(live.role_home(0) / "node.json")
    wave_size = min(2 * settings["collector_workers"], settings["max_pending"])
    need(0 < wave_size and 3 * wave_size <= load_count, "S04_W4_BOUNDED_WAVES")
    launched, last_height, pending = 0, None, None
    attempts, handover_trials = {}, []

    def admission():
        reply = live.api(0, "get_health")
        return (reply.get("data") or {}).get("ordinary_admission")

    def reaped_wave(wait=False):
        nonlocal pending
        if pending is None:
            return
        label, child, started, seconds, first, count = pending
        if child.poll() is None and not wait:
            need(time.monotonic() < started + seconds - 15, "S04_W4_OPTIONAL_PHASE_TIMEOUT")
            return
        try:
            need(child.wait(timeout=max(.01, started + seconds - 15 - time.monotonic())) == 0,
                 "S04_W4_OPTIONAL_PHASE_FAILED")
        finally:
            row = a7.b01.reaper.reap_owned_group(label, child, started + seconds)
            s02.save(live.owned.root / f"{label}-finite.json", row)
            pending = None
        need(row["group_empty"] and not row["forced"], "S04_W4_OPTIONAL_PHASE_CLEANUP")
        lines = (live.owned.root / f"{label}.stdout").read_text().splitlines()
        results = [json.loads(line.split(CAPACITY_RESULT, 1)[1]) for line in lines if CAPACITY_RESULT in line]
        need(len(results) == 1 and results[0]["phase"] == "s04-load-submit" and
             any("1 passed; 0 failed; 0 ignored" in line for line in lines), "S04_W4_EXACT_SUBMIT_PHASE")
        rows = results[0]["submissions"]
        need({row["index"] for row in rows} == set(range(first, first + count)), "S04_W4_EXACT_WAVE_DENOMINATOR")
        for trial in rows:
            candidate = candidates[trial["index"]]
            need(all(trial[field] == candidate[field] for field in
                     ("tx_id_hex", "candidate_sha256", "candidate_bytes", "candidate_work")) and
                 trial["began_unix_ns"] <= trial["ended_unix_ns"], "S04_W4_EXACT_WAVE_ORIGINAL")
            attempts[trial["index"]] = trial
        live.mark("protected_optional_wave_completed", first=first, count=count, attempts=rows,
                  ordinary_admission=admission())

    def pulse(limit, *, force=False, phase="native-completion"):
        nonlocal launched, last_height, pending
        reaped_wave()
        height = live.tip((0,))
        if pending is not None or launched >= limit or (height == last_height and not force):
            return
        count = min(wave_size, limit - launched)
        first = load_start + launched
        label = f"protected-optional-{first:02}"
        path = live.owned.root / f"{label}.request.json"
        timeout = (settings["request_timeout_ms"] + 999) // 1000 * count
        s02.save(path, {"phase": "s04-load-submit", "root": str(root), "api_address": live.nodes[0]["api"],
                        "timeout_seconds": timeout, "load_start": first, "load_count": count})
        now = time.monotonic()
        started_unix_ns = time.time_ns()
        child = live.owned.spawn(label, [live.owner, "--exact", CAPACITY_FIXTURE, "--ignored", "--nocapture",
                                       "--test-threads=1"], {"CEC_DPOS_S02_FEE_REQUEST": str(path)})
        pending = (label, child, now, timeout + 20, first, count)
        launched += count
        last_height = height
        live.mark("protected_optional_wave_started", first=first, count=count, height=height, role=0, phase=phase,
                  pressure_start_unix_ns=started_unix_ns, ordinary_admission=admission())

    def imported():
        financial = live.financial_status(0)
        joining = bool(financial and financial["consensus_ready"] and not financial["financial_ready"])
        pulse(2 * wave_size if joining else wave_size, force=joining,
              phase="financial-handover" if joining else "held-reservation")
        join()
        financial = live.financial_status(0)
        if (financial is None or not financial["financial_ready"] or
                financial["completed_handovers"] <= prior["completed_handovers"]):
            return None
        reply = live.api(0, "continue_reserved_payment", payment_b64=payment_b64,
                         reserve_b64=reserve_b64, check_only=True)
        handover_trials.append({"height": live.tip((0,)), "ok": reply.get("ok"), "code": reply.get("code")})
        if not reply.get("ok"):
            need(reply.get("code") in {"NOT_READY", "BUSY"}, "S04_W4_IMPORTED_RESERVE_REFUSED")
            return None
        need(reply["data"]["tx_id_hex"] == tx and reply["data"]["status"] == "IMPORTED_RESERVATION_READY" and
             artifact("payment") == payment_b64 and artifact("reservation_certificate") == reserve_b64,
             "S04_W4_EXACT_IMPORTED_RESERVATION")
        return {k: financial[k] for k in ("completed_handovers", "financial_authority_hex", "installed_root_hex",
                                         "reserved_journal_bytes", "active_financial_dependencies")}

    imported_cut = live.wait(imported, "S04_W4_EXACT_RESERVATION_HANDOVER", 180)
    live.mark("protected_original_imported", transaction=tx, height=live.tip((0,)),
              imported_cut=imported_cut, handover_trials=handover_trials)

    gate = root / "owner-deposit-continuation-ready.json"
    released = root / "owner-deposit-optional-active.json"
    before_dispatch = []
    gate_start = load_start + launched

    def continue_under_pressure():
        reaped_wave()
        if gate.is_file() and not released.is_file():
            try:
                ready = read(gate)
            except json.JSONDecodeError:
                return  # The fixture writes this private marker once before dispatch.
            need(ready["transaction"] == tx and ready["candidate_sha256"] == original["candidate_sha256"],
                 "S04_W4_WRONG_CONTINUATION_READY")
            for index, trial in attempts.items():
                if index < gate_start or trial.get("status") != "PENDING_UNKNOWN":
                    continue
                optional = live.api(0, "get_payment_status", tx_id_hex=trial["tx_id_hex"])
                status = optional.get("data") or {}
                if status.get("status") == "FINAL_NOT_YET_SPENDABLE" and status["receipt_b64"]:
                    need(optional.get("ok") and status["tx_id_hex"] == trial["tx_id_hex"], "S04_W4_OPTIONAL_IDENTITY")
                    before_dispatch.append({"index": index, "tx_id_hex": trial["tx_id_hex"], "status": status["status"]})
            if before_dispatch:
                released_unix_ns = time.time_ns()
                s02.artifacts.write_json(released, ready)
                live.mark("protected_continuation_released_under_pressure", ready=ready, optional=before_dispatch,
                          observed_height=live.tip((0,)), release_unix_ns=released_unix_ns,
                          ordinary_admission=admission())
            else:
                pulse(load_count - wave_size, force=True, phase="before-protected-publication")
        elif released.is_file():
            pulse(load_count)
        join()

    continued = owner("continue-reserved", continue_under_pressure)
    need(released.is_file() and all(continued[key] == original[key] for key in ("transaction", "candidate_sha256")),
         "S04_W4_SAME_PROTECTED_CONTINUATION")
    live.mark("protected_original_continued", result=continued)

    def maintain_pressure():
        pulse(load_count)
        join()

    inclusion = live.committed_original(original["candidate_sha256"], held_height, 0, maintain_pressure)
    _, block = live.rpc(0, f"/block?height={inclusion}")
    prefix = struct.pack("<I", len(payment)) + payment + struct.pack("<I", len(reserve)) + reserve
    matches = 0
    for envelope in block["block"]["data"]["txs"] or []:
        raw = base64.b64decode(envelope, validate=True)
        if raw[4:].startswith(prefix) and len(raw) > len(prefix) + 8:
            publish = raw[len(prefix) + 4:]
            need(struct.unpack_from("<I", raw)[0] == len(raw) - 4 and
                 struct.unpack_from("<I", publish)[0] == len(publish) - 4, "S04_W4_NATIVE_RECEIPT_FRAME")
            matches += 1
    need(matches == 1, "S04_W4_EXACT_NATIVE_RECEIPT")

    def signed_successor():
        reaped_wave()
        if live.tip(roles) >= inclusion + 1:
            return inclusion + 1
        maintain_pressure()
        return None

    successor = live.wait(signed_successor, "S04_W4_SIGNED_NATIVE_SUCCESSOR", 80)
    reaped_wave(wait=True)
    _, following = live.rpc(0, f"/block?height={successor}")
    need(following["block"]["last_commit"]["block_id"] == block["block_id"], "S04_W4_EXACT_SIGNED_PREDECESSOR")
    live.mark("protected_original_native_completed", height=inclusion, transaction=tx, successor=successor,
              native_block=block["block_id"], signed_successor_block=following["block_id"],
              optional_submission_attempts=len(attempts), ordinary_admission=admission())
    native_overlap = measure_native_overlap(
        live.output, inclusion, attempts, transaction=tx, block_hash=block["block_id"]["hash"],
        next_app_hash=following["block"]["header"]["app_hash"], generation=live.generations[0], roles=roles,
    )
    live.mark("protected_original_native_overlap", evidence=native_overlap)

    reconciled_height = None

    def reconciled():
        nonlocal reconciled_height
        height = live.tip((0,))
        if height == reconciled_height:
            join()
            return None
        reconciled_height = height
        results = live.fee("s04-load-status", label=f"w4-status-h{height}",
                           load_start=load_start, load_count=launched)["statuses"]
        need({row["index"] for row in results} == set(attempts), "S04_W4_OPTIONAL_STATUS_DENOMINATOR")
        for result in results:
            tried = attempts[result["index"]]
            need(result["tx_id_hex"] == tried["tx_id_hex"], "S04_W4_OPTIONAL_RECONCILIATION_IDENTITY")
            if result.get("status") == "CHECKPOINTED":
                continue
            if result.get("status") == "UNKNOWN" and tried.get("observation") == result.get("observation") == "NATIVE_REPLY":
                prior_refusal = tried.get("code") in {"NOT_READY", "BUSY", "CAPACITY_EXHAUSTED"}
                exhausted = native_overlap["zero_vote_refusals"].get(result["index"])
                if ((prior_refusal and result.get("operator_failure") is None) or
                        (exhausted and result.get("operator_failure") == "UNAVAILABLE")):
                    absent = optional_writer_absence(live, result["tx_id_hex"], roles if exhausted else (0,))
                    if absent is None:
                        join()
                        return None
                    result["zero_vote_refusal"] = exhausted
                    result["writer_absence"] = absent
                    continue
            join()
            return None
        return results

    terminal = live.wait(reconciled, "S04_W4_OPTIONAL_ORIGINS_RECONCILED", 150)
    active_indices = {row["index"] for row in before_dispatch}
    overlap = [row for row in terminal if row.get("status") == "CHECKPOINTED" and
               (row["checkpoint_height"] == inclusion or
                (row["index"] in active_indices and row["checkpoint_height"] > inclusion))]
    need(bool(overlap or native_overlap["proof_overlap"]), "S04_W4_NO_OPTIONAL_NATIVE_OVERLAP")

    confirmed = owner("confirm", join)
    need(confirmed["transaction"] == tx and confirmed["height"] == inclusion and confirmed["claim_outputs"] == 1 and
         confirmed["principal_atoms"] == 25 and confirmed["fee"] == 0 and confirmed["duplicate_refused"] and
         confirmed["retained_lookup"], "S04_W4_PROTECTED_ZERO_FEE_ACCOUNTING")
    result = {"transaction": tx, "source": source, "pool": pool, "principal_atoms": 25, "fee": 0,
              "candidate_sha256": original["candidate_sha256"], "inclusion_height": inclusion,
              "signed_successor_height": successor, "overlap": overlap, "native_overlap": native_overlap,
              "optional_transfers": [{"transaction": row["tx_id_hex"], "height": row["checkpoint_height"]}
                                     for row in terminal if row.get("status") == "CHECKPOINTED"],
              "optional_absent": [{"index": row["index"], "transaction": row["tx_id_hex"]}
                                  for row in terminal if row.get("writer_absence")]}
    live.mark("protected_original_confirmed", result=result, optional_terminal=terminal)
    return result
