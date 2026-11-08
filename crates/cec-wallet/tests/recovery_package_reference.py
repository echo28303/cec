#!/usr/bin/env python3
"""Independent W03 recovery plaintext framing reference, standard library only.

This implements the written CECW03RC v1 framing, not recovery validation or age.
The fixed vector contains conspicuously synthetic checkpoint/kit/card strings;
accepting its framing MUST NOT authenticate a catalog, root, kit, or trust card.
No production module, real factor, private fixture, or native worker is used.

Fields are big-endian: magic/version, recipient[32], wallet[32], root_ref[32],
generation:u64, catalog_digest[32], root[32], catalog_key[32], checkpoint:blob,
count:u16, then ordered (path[40], association[32], kit:blob, card:blob) records.
A blob has a nonzero u32 length followed by exact bytes. Path is version:u16=1,
namespace[32], account_index:u32, purpose:u16=1. Paths strictly increase by bytes.
This CLI prints only sizes and SHA-256 digests, including on valid input.
"""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys


MAGIC = b"CECW03RC\x00\x01"
MAX_PLAINTEXT = 63 * 1024 * 1024
MAX_CHECKPOINT = 8_388_663
MAX_KIT = 3 * 1024 * 1024
MAX_CARD = 4096
MAX_ACCOUNTS = 16


class Invalid(ValueError):
    """Content-free framing refusal."""


def require(condition):
    if not condition:
        raise Invalid("RECOVERY_REFERENCE_INVALID")


def fixed32(value):
    require(isinstance(value, bytes) and len(value) == 32)
    return value


def path_bytes(namespace, account_index):
    require(isinstance(account_index, int) and 0 <= account_index <= 0xFFFFFFFF)
    return b"\x00\x01" + fixed32(namespace) + struct.pack(">IH", account_index, 1)


@dataclass(frozen=True, repr=False)
class Factor:
    path: bytes
    association: bytes
    kit: bytes
    card: bytes


@dataclass(frozen=True, repr=False)
class Payload:
    recipient: bytes
    wallet: bytes
    root_ref: bytes
    generation: int
    catalog_digest: bytes
    root: bytes
    catalog_key: bytes
    checkpoint: bytes
    factors: tuple


def validate_path(path):
    require(isinstance(path, bytes) and len(path) == 40)
    require(path[:2] == b"\x00\x01" and path[-2:] == b"\x00\x01")


def encode(payload):
    require(1 <= len(payload.factors) <= MAX_ACCOUNTS)
    require(isinstance(payload.generation, int) and 0 <= payload.generation < 2**64)
    out = bytearray(MAGIC)
    for value in (payload.recipient, payload.wallet, payload.root_ref):
        out.extend(fixed32(value))
    out.extend(struct.pack(">Q", payload.generation))
    for value in (payload.catalog_digest, payload.root, payload.catalog_key):
        out.extend(fixed32(value))

    def blob(value, cap):
        require(isinstance(value, bytes) and 0 < len(value) <= cap)
        require(len(out) + 4 + len(value) <= MAX_PLAINTEXT)
        out.extend(struct.pack(">I", len(value)))
        out.extend(value)

    blob(payload.checkpoint, MAX_CHECKPOINT)
    out.extend(struct.pack(">H", len(payload.factors)))
    previous = None
    for factor in payload.factors:
        validate_path(factor.path)
        require(previous is None or previous < factor.path)
        previous = factor.path
        require(fixed32(factor.association) != bytes(32))
        out.extend(factor.path)
        out.extend(factor.association)
        blob(factor.kit, MAX_KIT)
        blob(factor.card, MAX_CARD)
    require(len(out) <= MAX_PLAINTEXT)
    return bytes(out)


def decode(raw):
    require(isinstance(raw, bytes) and len(raw) <= MAX_PLAINTEXT)
    at = 0

    def take(size):
        nonlocal at
        require(0 <= size <= len(raw) - at)
        result = raw[at:at + size]
        at += size
        return result

    def blob(cap):
        size = int.from_bytes(take(4), "big")
        require(0 < size <= cap)
        return take(size)  # remaining-input check precedes the slice allocation

    require(take(10) == MAGIC)
    recipient, wallet, root_ref = take(32), take(32), take(32)
    generation = int.from_bytes(take(8), "big")
    digest, root, key = take(32), take(32), take(32)
    checkpoint = blob(MAX_CHECKPOINT)
    count = int.from_bytes(take(2), "big")
    require(1 <= count <= MAX_ACCOUNTS)
    require(count * 82 <= len(raw) - at)  # smallest record has two one-byte blobs
    factors = []
    previous = None
    for _ in range(count):
        path = take(40)
        validate_path(path)
        require(previous is None or previous < path)
        previous = path
        association = take(32)
        require(association != bytes(32))
        factors.append(Factor(path, association, blob(MAX_KIT), blob(MAX_CARD)))
    require(at == len(raw))
    return Payload(recipient, wallet, root_ref, generation, digest, root, key,
                   checkpoint, tuple(factors))


def synthetic_payload():
    """Fixed, public test values, never usable real catalog/kit credentials."""
    return Payload(
        recipient=b"\x53" * 32, wallet=b"\x54" * 32, root_ref=b"\x55" * 32,
        generation=0x0102030405060708, catalog_digest=b"\x56" * 32,
        root=b"\x51" * 32, catalog_key=b"\x52" * 32,
        checkpoint=b"SYNTHETIC-NOT-A-CATALOG-CHECKPOINT",
        factors=tuple(Factor(
            path_bytes(b"\x61" * 32, index), bytes([association]) * 32,
            f"SYNTHETIC-NOT-A-CECS26KIT-account-{index}".encode("ascii"),
            f"SYNTHETIC-NOT-A-TRUST-CARD-account-{index}".encode("ascii"),
        ) for index, association in ((0, 0x71), (9, 0x72))),
    )


def descriptor(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def summary(raw, payload):
    return {
        "plaintext": descriptor(raw),
        "checkpoint": descriptor(payload.checkpoint),
        "accounts": [{"path": descriptor(f.path),
                      "kit": descriptor(f.kit), "card": descriptor(f.card)}
                     for f in payload.factors],
    }


def self_test():
    raw = encode(synthetic_payload())
    require(decode(raw) == synthetic_payload())
    require(encode(decode(raw)) == raw)
    # Fixed offsets derive from the written fields, independently of encode().
    checkpoint_length_at = 10 + 32 * 6 + 8
    count_at = checkpoint_length_at + 4 + len(synthetic_payload().checkpoint)
    first_path_at = count_at + 2
    first = synthetic_payload().factors[0]
    first_record_size = 40 + 32 + 4 + len(first.kit) + 4 + len(first.card)
    second_path_at = first_path_at + first_record_size
    mutations = [raw + b"\x00", raw[:-1], raw[:9], b"X" + raw[1:]]

    def changed(at, replacement):
        return raw[:at] + replacement + raw[at + len(replacement):]

    mutations.extend([
        changed(8, b"\x00\x02"),
        changed(checkpoint_length_at, struct.pack(">I", MAX_CHECKPOINT + 1)),
        changed(checkpoint_length_at, bytes(4)),
        changed(count_at, bytes(2)),
        changed(count_at, struct.pack(">H", MAX_ACCOUNTS + 1)),
        changed(first_path_at, b"\x00\x02"),
        changed(first_path_at + 38, b"\x00\x02"),
        changed(first_path_at + 40, bytes(32)),
        changed(first_path_at + 72, bytes(4)),
        changed(first_path_at + 72, struct.pack(">I", MAX_KIT + 1)),
        changed(second_path_at, first.path),  # duplicate/unsorted path
        changed(first_path_at + 76 + len(first.kit), struct.pack(">I", MAX_CARD + 1)),
    ])
    for bad in mutations:
        try:
            decode(bad)
        except Invalid:
            continue
        raise Invalid("RECOVERY_REFERENCE_MUTATION_ACCEPTED")
    return {"self_test": "PASS", "refusals": len(mutations),
            "synthetic_plaintext": descriptor(raw)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write-vector", metavar="PATH", type=Path)
    mode.add_argument("--check", metavar="PATH", type=Path)
    mode.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        if args.self_test:
            result = self_test()
        elif args.write_vector is not None:
            raw = encode(synthetic_payload())
            # Never replace an existing file, including an accidental real input.
            with args.write_vector.open("xb") as output:
                output.write(raw)
            result = summary(raw, decode(raw))
        else:
            with args.check.open("rb") as source:
                raw = source.read(MAX_PLAINTEXT + 1)
            result = summary(raw, decode(raw))
    except (Invalid, OSError, OverflowError, struct.error):
        print("RECOVERY_REFERENCE_REFUSED", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
