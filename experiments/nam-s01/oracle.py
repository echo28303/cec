#!/usr/bin/env python3
"""Independent exact-integer monetary oracle for synthetic NAM-S01 cases.

This checks arithmetic and padding only. It establishes no membership,
authorization, commitment, nullifier, or cryptographic verification claim.
Asset identities are complete pairs of 128-bit limbs, never field reductions.
Python integers are unbounded; no circuit grouping or field code is imported.
"""

import argparse
import json
import re
import sys
from collections import defaultdict


INPUT_SLOTS = 3
OUTPUT_SLOTS = 7
AMOUNT_LIMIT = 1 << 64
ASSET_LIMB_LIMIT = 1 << 128
CEC = (0, 0)
DECIMAL = re.compile(r"0|[1-9][0-9]*")


class Refusal(ValueError):
    """A monetary witness violates the experimental integer contract."""


def integer(value, label):
    if not isinstance(value, str) or DECIMAL.fullmatch(value) is None:
        raise Refusal(f"{label}: expected canonical nonnegative decimal string")
    return int(value)


def notes(rows, count, label):
    if not isinstance(rows, list) or len(rows) != count:
        raise Refusal(f"{label}: expected exactly {count} padded slots")
    totals = defaultdict(int)
    real = 0
    for index, row in enumerate(rows):
        where = f"{label}[{index}]"
        if not isinstance(row, dict):
            raise Refusal(f"{where}: expected note object")
        active = integer(row.get("active"), f"{where}.active")
        if active not in (0, 1):
            raise Refusal(f"{where}: selector must be boolean")
        asset = row.get("asset")
        if not isinstance(asset, list) or len(asset) != 2:
            raise Refusal(f"{where}: asset must have two limbs")
        asset = tuple(integer(x, f"{where}.asset[{i}]") for i, x in enumerate(asset))
        if any(x >= ASSET_LIMB_LIMIT for x in asset):
            raise Refusal(f"{where}: asset limb exceeds 128 bits")
        amount = integer(row.get("amount"), f"{where}.amount")
        if amount >= AMOUNT_LIMIT:
            raise Refusal(f"{where}: amount exceeds 64 bits")
        if not active:
            if amount != 0 or asset != CEC:
                raise Refusal(f"{where}: dummy must have zero amount and asset limbs")
            continue
        if amount == 0:
            raise Refusal(f"{where}: real note must have positive value")
        real += 1
        totals[asset] += amount
    return totals, real


def evaluate(case):
    """Return exact per-asset balances or raise Refusal; ignore crypto fields."""
    inputs, real_inputs = notes(case.get("inputs"), INPUT_SLOTS, "inputs")
    outputs, real_outputs = notes(case.get("outputs"), OUTPUT_SLOTS, "outputs")
    fee = integer(case.get("fee"), "fee")
    if fee >= AMOUNT_LIMIT:
        raise Refusal("fee exceeds 64 bits")

    # From slot counts and individual bounds, including repeats of one asset:
    # every input sum <= 3*(2^64-1), every output+fee sum <= 8*(2^64-1).
    # These exact bounds apply even to the sum across *all* assets. They are
    # well below the Pasta field modulus, but this model does no field math.
    if sum(inputs.values()) >= INPUT_SLOTS * AMOUNT_LIMIT:
        raise Refusal("input aggregate exceeds slot-derived bound")
    if sum(outputs.values()) + fee >= (OUTPUT_SLOTS + 1) * AMOUNT_LIMIT:
        raise Refusal("output-plus-fee aggregate exceeds slot-derived bound")

    assets = set(inputs) | set(outputs)
    if fee:
        assets.add(CEC)
    balances = []
    for asset in sorted(assets):
        debit = fee if asset == CEC else 0
        incoming, outgoing = inputs.get(asset, 0), outputs.get(asset, 0)
        if incoming != outgoing + debit:
            raise Refusal(
                f"asset {asset}: inputs={incoming}, outputs={outgoing}, CEC-fee={debit}"
            )
        balances.append(
            {"asset": [str(x) for x in asset], "inputs": str(incoming),
             "outputs": str(outgoing), "fee": str(debit)}
        )
    return {"real_inputs": real_inputs, "real_outputs": real_outputs,
            "balances": balances}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="runner's synthetic case JSON, or - for stdin")
    args = parser.parse_args()
    if args.path == "-":
        document = json.load(sys.stdin)
    else:
        with open(args.path, encoding="utf-8") as stream:
            document = json.load(stream)
    cases = document.get("cases") if isinstance(document, dict) else None
    if not isinstance(cases, list) or not cases:
        parser.error("expected a nonempty cases array")
    failures = 0
    names = set()
    for case in cases:
        if not isinstance(case, dict) or not isinstance(case.get("name"), str):
            parser.error("every case must have a string name")
        if type(case.get("expected")) is not bool:
            parser.error(f"{case['name']}: expected must be boolean")
        if case["name"] in names:
            parser.error(f"duplicate case name: {case['name']}")
        names.add(case["name"])
        try:
            detail = evaluate(case)
            accepted = True
        except Refusal as error:
            accepted, detail = False, {"refusal": str(error)}
        passed = accepted == case["expected"]
        failures += not passed
        print(json.dumps({"name": case["name"], "status": "PASS" if passed else "FAIL",
                          "integer_accepted": accepted, **detail}, sort_keys=True))
    print(f"integer oracle: {len(cases) - failures} PASS / {failures} FAIL")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
