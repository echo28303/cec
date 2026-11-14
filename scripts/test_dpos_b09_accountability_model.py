#!/usr/bin/env python3
"""QDT-1 counterexample DATA. Ideal authentication; no keys, crypto or CEC runtime.

Run directly with Python. Times are synthetic milliseconds. Statements represent
already authenticated objects; their encoding is a model transcript, not a wire
format. A truthful nonreceipt statement need not establish individual fault.
"""
from dataclasses import asdict, dataclass, replace
import json


@dataclass(frozen=True)
class Duty:
    context: str = "QDT-1/DATA/network-genesis-profile-binding"
    pool: str = "stable-T"
    key: str = "T-at-H1"
    authority: tuple = (("A", 10), ("B", 10), ("C", 10), ("T-at-H1", 10))
    height: int = 1
    round: int = 0
    successor: str = "H2/valid-canonical-commit/T-Absent"
    opening: str = "H3/finalized-challenge"
    request: str = "one-request"
    segment: str = "effective-activation-1"
    wait: int = 12


@dataclass(frozen=True)
class Statement:
    duty: Duty
    signer: str
    kind: str
    elapsed: int


def transcript(duty, statements):
    return json.dumps(
        {"scope": "DATA/ideal-authentication", "duty": asdict(duty),
         "statements": [asdict(s) for s in sorted(statements, key=lambda s: (s.signer, s.kind))]},
        sort_keys=True, separators=(",", ":"),
    )


def candidate(duty, statements, *, history=True, finalized=True):
    """The disputed conditional predicate, NEVER a CEC fault verifier.

    Grants valid signatures/opening/authority as ideal input. No parameter claims
    to authenticate network synchrony or truthful timer rates from these bytes.
    """
    if not history or not finalized:
        return "UNKNOWN"
    power = dict(duty.authority)
    seen, totals = set(), {"RECEIVED": 0, "NO_RESPONSE": 0}
    for s in statements:
        if (s.duty != duty or s.signer == duty.key or s.signer not in power
                or s.kind not in totals or (s.signer, s.kind) in seen
                or not 0 <= s.elapsed <= 2**64 - 1
                or (s.kind == "RECEIVED" and s.elapsed > duty.wait)
                or (s.kind == "NO_RESPONSE" and s.elapsed != duty.wait)):
            return "REFUSED"
        seen.add((s.signer, s.kind))
        totals[s.kind] += power[s.signer]
    # A contradictory pair cannot be resolved by selecting a preferred subset.
    if any((key, "RECEIVED") in seen and (key, "NO_RESPONSE") in seen for key in power):
        return "UNKNOWN_CONTRADICTION"
    total = sum(power.values())
    received = 3 * totals["RECEIVED"] > 2 * total
    timeout = 3 * totals["NO_RESPONSE"] > 2 * total
    if received and timeout:
        return "UNKNOWN_CONTRADICTION"
    return "DELIVERED_CONDITIONALLY" if received else "FAULT_CONDITIONALLY" if timeout else "UNKNOWN"


def world(duty, send_at, arrivals, *, withheld=()):
    """All witnesses learn C at t=0, use perfect timers, and tell the truth.

    Arrival None means not received by closure. The target's send time is private
    world information and is deliberately absent from the verifier transcript.
    """
    assert send_at is None or all(t is None or t >= send_at for t in arrivals.values())
    statements = []
    for key, _ in duty.authority:
        if key == duty.key or key in withheld:
            continue
        arrival = arrivals.get(key)
        kind = "RECEIVED" if arrival is not None and arrival <= duty.wait else "NO_RESPONSE"
        statements.append(Statement(duty, key, kind, arrival if kind == "RECEIVED" else duty.wait))
    return statements


def main():
    duty = Duty()
    silent = world(duty, None, {"A": None, "B": None, "C": None})
    partitioned = world(duty, 1, {"A": 13, "B": 13, "C": 13})
    assert transcript(duty, silent) == transcript(duty, partitioned)
    assert candidate(duty, silent) == candidate(duty, partitioned) == "FAULT_CONDITIONALLY"

    # In a DATA synchronous example: delta=5, processing=1, rate<=1.01;
    # wait/(1.01)>2*delta+processing. Even the latest honest arrival is timely.
    assert duty.wait * 100 > 101 * (2 * 5 + 1)
    timely = world(duty, 6, {"A": 11, "B": 11, "C": 11})
    assert candidate(duty, timely) == "DELIVERED_CONDITIONALLY"
    # Canonical omission does not change these additional delivery observations.
    assert "T-Absent" in duty.successor
    assert candidate(duty, world(duty, 1, {"A": 2, "B": 2, "C": 2}, withheld=("C",))) == "UNKNOWN"
    assert candidate(duty, silent[:2]) == "UNKNOWN"  # 20/40, not >2/3
    assert candidate(duty, []) == "UNKNOWN"  # missing receipts are not timeouts
    assert candidate(duty, silent, history=False) == "UNKNOWN"
    assert candidate(duty, silent, finalized=False) == "UNKNOWN"  # no D in a halt
    assert candidate(duty, silent + [silent[0]]) == "REFUSED"
    assert candidate(replace(duty, context="foreign-profile"), silent) == "REFUSED"
    assert candidate(replace(duty, key="new-current-key"), silent) == "REFUSED"
    assert candidate(duty, silent + [Statement(duty, "A", "RECEIVED", 2)]) == "UNKNOWN_CONTRADICTION"
    # Strict weighted power, not three independent operators or identity count.
    unequal = replace(duty, authority=(("A", 1), ("B", 1), ("C", 1), ("T-at-H1", 7)))
    assert candidate(unequal, [replace(s, duty=unequal) for s in silent]) == "UNKNOWN"

    # Check the proposed retain-all bound, excluding existing native proof bytes.
    n, horizon = 32, 128
    opening_bytes = 8 + 14 * 32 + (8 + 4 + 8 + 8 + 8) + 32
    response_bytes = 8 + 32 + 32 + 64
    attestation_bytes = 8 + 32 + 32 + 1 + 8 + 32 + 64
    per_duty = opening_bytes + response_bytes + 2 * n * attestation_bytes + 16
    assert (opening_bytes, response_bytes, attestation_bytes, per_duty) == (524, 136, 177, 12004)
    assert 32 * horizon * per_duty == 49_168_384 > 16 * 1024 * 1024
    assert horizon < 1000  # current B03 horizon cannot contain a full window
    result = {
        "result": "PASS: counterexample reproduced; QDT-1 CONSTRUCTION_BLOCKED",
        "scope": "DATA; no signature, delivery, runtime or B09 PASS claim",
        "common_transcript": json.loads(transcript(duty, silent)),
        "worlds": {"silent_target": "no response created",
                   "correct_partitioned_target": "sent at1; all witness arrivals13; deadline12"},
        "candidate_verdict_in_both": candidate(duty, silent),
        "decisive_missing_premise": "known delivery/processing/timer bound valid throughout this episode",
        "checks": ["identical transcript", "conditional positive", "omitted canonical vote",
                   "withheld receipts", "withheld timeout", "no receipt", "missing history",
                   "halt", "duplicate", "context", "historical key", "contradiction",
                   "weighted power", "capacity and horizon"],
        "retain_all_bytes_at_H128": 32 * horizon * per_duty,
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
