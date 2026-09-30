#!/usr/bin/env python3
"""Create fixed public W06 inputs without identities, keys, state, or results."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path


READINESS = "cec-a5-w06-readiness-workload-v2"
MEASURED = "cec-a5-w06-measured-workload-v1"
INITIALIZER = "cec-lab-plan-v0"
LOCAL = {"checkpoint_interval_ms": 15000, "proof_workers": 2,
    "verification_workers": 1, "node_proof_threads": 1, "collector_workers": 1,
    "max_pending": 4, "max_per_peer": 4, "request_timeout_ms": 2000,
    "engine_workers": 1}
LIMITS = {"max_transaction_bytes": 10000, "max_frame_bytes": 65536,
    "max_checkpoint_bytes": 65536, "max_checkpoint_transactions": 16}
CATEGORIES = ("invalid_envelope", "over_bound_frame", "truncated_interrupted",
              "malformed_proof")


class Refused(ValueError):
    pass


def need(value, code):
    if not value:
        raise Refused(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def workload(purpose):
    need(purpose in ("readiness", "measured"), "PURPOSE")
    readiness = purpose == "readiness"
    honest = 2 if readiness else 60
    malformed = 16 if readiness else 160
    duration = 10_000 if readiness else 100_000
    cadence = 5_000 if readiness else 2_000
    return {
        "schema": READINESS if readiness else MEASURED,
        "purpose": ("READINESS_EXCLUDED_FROM_PERFORMANCE_POPULATION" if readiness else
                    "FUTURE_MEASURED_POPULATION_NOT_AUTHORIZED_IN_THIS_GOAL"),
        "population": ("w06-successor-readiness-v1" if readiness else
                       "w06-successor-measured-v1-fresh-population"),
        "seed": 20260930,
        "honest": {
            "warmup_actions": 1, "measured_actions": honest,
            "arrival_interval_ms": cadence, "max_outstanding": 2,
            "layout": "unique_sender_genesis_notes_shared_measured_recipient_disjoint_warmup",
            "ordinary_driver": "cec-wallet concurrent_load; actual independently verified finality",
        },
        "malformed": {
            "attempts": malformed * len(CATEGORIES),
            "offered_duration_ms": duration,
            "rate_per_second": 6.4,
            "max_outstanding": 4,
            "categories": {name: malformed for name in CATEGORIES},
            "proof_source": ("fresh disposable genuine Orchard proof; substitute current same-run "
                "accepted root, mutate proof, reauthorize exact digest; NativeCrypto=InvalidProof"),
            "proof_entrypoint": ("cec uses production CEC Noise/TCP/Yamux fixed request type 1 and "
                "requires exact response type 10 INVALID_PROOF; bft-control uses native Comet "
                "broadcast_tx_sync -> ABCI CheckTx"),
            "framing_entrypoint": ("production CEC Noise/TCP/Yamux fixed request transport in both modes; "
                "architectural transport pressure is labeled separately from proof verification"),
        },
        "boundaries": {"warmup_disjoint": True,
            "release_barrier": "after warmup and any genuine proof pregeneration; before measured arrivals",
            "drain_seconds": 120,
            "outer_timeout_seconds": 600 if readiness else 1250,
            "not_dispatched_before_deadline_is_censored": True},
        "actions": [{"index": index, "sample": "warmup" if index == 0 else "measured",
            "sender": f"s{index:02}", "recipient": "r00" if index == 0 else "r-measured", "amount": 40,
            "scheduled_offset_ms": None if index == 0 else (index - 1) * cadence}
            for index in range(honest + 1)],
        "rationale": ("Readiness uses the smallest two-action mixed path at offsets 0/5s." if readiness else
            "The future measured case keeps 6.4 malformed attempts/s for 100s and 60 independent "
            "honest arrivals every 2s through 118s; generation shortfall remains a reported bottleneck."),
    }


def validate(value, purpose):
    expected = workload(purpose)
    need(value == expected, "WORKLOAD")
    need(sum(value["malformed"]["categories"].values()) == value["malformed"]["attempts"],
         "MALFORMED_DENOMINATOR")
    need(value["malformed"]["rate_per_second"] ==
         value["malformed"]["attempts"] / (value["malformed"]["offered_duration_ms"] / 1000),
         "MALFORMED_RATE")
    return value


def initializer(purpose, mode):
    need(purpose in ("readiness", "measured") and mode in ("cec", "bft-control"), "INITIALIZER")
    count = 3 if purpose == "readiness" else 61
    wallets = [{"name": "r00", "allocations_atomic": []},
               {"name": "r-measured", "allocations_atomic": []}]
    for index in range(count):
        wallets.append({"name": f"s{index:02}", "allocations_atomic": ["100"]})
    return {"schema": INITIALIZER, "mode": mode, "validator_count": 4,
        "wallets": wallets, "fixed_fee_atomic": "1", "consensus_limits": dict(LIMITS),
        "local": dict(LOCAL)}


def declaration(purpose, workload_sha, plans):
    readiness = purpose == "readiness"
    order = (("cec", "consensus_only", 1), ("bft-control", "consensus_only", 1)) if readiness else (
        ("cec", "real_wallet", 1), ("bft-control", "real_wallet", 1),
        ("bft-control", "real_wallet", 2), ("cec", "real_wallet", 2),
        ("cec", "consensus_only", 1), ("bft-control", "consensus_only", 1),
        ("bft-control", "consensus_only", 2), ("cec", "consensus_only", 2))
    return {"schema": "cec-a5-w06-public-inputs-v2", "case": "W06", "purpose": purpose,
        "state": ("PUBLIC_INPUTS_ONLY_NATIVE_NOT_RUN" if readiness else
                  "FUTURE_MEASURED_INPUTS_ONLY_EXECUTION_NOT_AUTHORIZED"),
        "workload": {"path": "workload.json", "sha256": workload_sha},
        "runs": [{"order": index, "mode": mode, "kind": kind, "repetition": repetition,
            "initializer": plans[mode], "fresh_run_name_template":
                f"a5-w06-{purpose}-o{index:02}-{mode.replace('-control','')}-{kind.replace('_','')}-{{fresh_suffix}}",
            "driver": ("ordinary concurrent real-wallet driver with actual finality" if kind == "real_wallet" else
                "ordinary concurrent consensus-only driver with genuine proof preparation before arrivals")}
            for index, (mode, kind, repetition) in enumerate(order, 1)],
        "attempt_budget": ({"required_fresh_identities": 2, "diagnosed_repair_identities": 2,
            "maximum_fresh_initializations": 4} if readiness else
            {"independent_repetitions_per_mode_and_kind": 2, "fresh_identities": 8, "repair_retries": 0}),
        "retry_rule": ("At most one fresh replacement per mode after a diagnosed defect; retain failure."
            if readiness else "No retry-until-pass; a repair requires a new predeclared campaign."),
        "population_rule": "Never pool readiness, historical 64-slot, or future measured results.",
        "source_binding_required": True, "stopped_replay_collection_required": True}


def write_new(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def generate(purpose, output):
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and not output.exists(),
         "FRESH_ABSOLUTE_OUTPUT")
    output.mkdir(mode=0o700)
    raw = encoded(validate(workload(purpose), purpose))
    write_new(output / "workload.json", raw)
    plans = {}
    for mode in ("cec", "bft-control"):
        plan_raw = encoded(initializer(purpose, mode))
        name = f"{mode}-initializer-plan.json"
        write_new(output / name, plan_raw)
        plans[mode] = {"path": name, "sha256": sha(plan_raw)}
    value = declaration(purpose, sha(raw), plans)
    write_new(output / "DECLARATION.json", encoded(value))
    descriptor = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try: os.fsync(descriptor)
    finally: os.close(descriptor)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--purpose", choices=("readiness", "measured"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(generate(args.purpose, args.output), sort_keys=True))


if __name__ == "__main__":
    try: main()
    except (OSError, Refused, ValueError, TypeError):
        raise SystemExit("CEC_A5_W06_INPUT_GENERATION_FAILED_PRIVATE_DETAILS_SUPPRESSED")
