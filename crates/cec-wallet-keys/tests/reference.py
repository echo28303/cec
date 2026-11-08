#!/usr/bin/env python3
"""Test-only independent W03 development-v1 reference; never use for real secrets.

Only fixed public synthetic inputs are used. No Rust code/constants are imported,
and no expected value originates from a Rust execution. The byte grammar comes
from docs/wallet-keys/DERIVATION.md and the S01 DERIVATION-BRIEF.md packet.

Default: verify the committed sibling vectors.txt without modifying it.
Explicit --write: regenerate that fixture from the same fixed inputs.
There is intentionally no caller-supplied secret, path, or derivation CLI.
"""

import argparse
import hashlib
import hmac
from pathlib import Path


def extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk, info, length):
    if not 0 <= length <= 255 * 32:
        raise ValueError("HKDF output length out of range")
    output = b""
    previous = b""
    for counter in range(1, (length + 31) // 32 + 1):
        previous = hmac.new(
            prk, previous + info + bytes([counter]), hashlib.sha256
        ).digest()
        output += previous
    return output[:length]


def hkdf(salt, ikm, info):
    return expand(extract(salt, ikm), info, 32)


def check_rfc5869():
    # SHA-256 Appendix A.1, A.2, A.3, verified against the primary RFC:
    # https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A
    # These check both Extract PRK and multi-block Expand OKM, including empty
    # salt/info. Hex strings below are published answers, not computed fixtures.
    cases = (
        (
            b"\x0b" * 22, bytes(range(13)), bytes(range(0xf0, 0xfa)), 42,
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865",
        ),
        (
            bytes(range(80)), bytes(range(0x60, 0xb0)),
            bytes(range(0xb0, 0x100)), 82,
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
            "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
            "cc30c58179ec3e87c14c01d5c1f3434f1d87",
        ),
        (
            b"\x0b" * 22, b"", b"", 42,
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8",
        ),
    )
    for number, (ikm, salt, info, length, expected_prk, expected_okm) in enumerate(
        cases, start=1
    ):
        prk = extract(salt, ikm)
        if prk.hex() != expected_prk:
            raise AssertionError(f"RFC 5869 A.{number}: Extract mismatch")
        if expand(prk, info, length).hex() != expected_okm:
            raise AssertionError(f"RFC 5869 A.{number}: Expand mismatch")
    return len(cases)


def fixture():
    salt = b"CEC-W03-DEV-HKDF-SHA256\x00" + (1).to_bytes(2, "big")
    if len(salt) != 26:
        raise AssertionError("development-v1 salt length mismatch")
    root_a, root_b = bytes(range(32)), bytes(range(0x20, 0x40))
    network_a, network_b = bytes(range(0xa0, 0xc0)), bytes(range(0xc0, 0xe0))
    # Rows 2-7 each change exactly one field relative to row 1. The final row
    # combines the alternate root/network, nonsymmetric index and test purpose.
    cases = (
        (root_a, network_a, 0, 1),
        (root_b, network_a, 0, 1),
        (root_a, network_b, 0, 1),
        (root_a, network_a, 1, 1),
        (root_a, network_a, 0x01020304, 1),
        (root_a, network_a, 0xffffffff, 1),
        (root_a, network_a, 0, 65535),
        (root_b, network_b, 0x01020304, 65535),
    )
    lines = [
        "# W03 development-v1 public synthetic known answers; unsuitable for funds.",
        "# Origin: independent standard-library Python reference.py, from the written",
        "# DERIVATION.md byte grammar; no Rust implementation/constants/output used.",
        "# HKDF primitive checked against RFC 5869 SHA-256 Appendix A.1-A.3.",
        "# Regenerate explicitly: python3 crates/cec-wallet-keys/tests/reference.py --write",
        "# Purpose 1 is financial; 65535 is solely a non-production test domain.",
        "# root_hex network_hex account_decimal purpose_decimal network_secret_hex account_secret_hex leaf_hex",
    ]
    leaves = set()
    for root, network, account, purpose in cases:
        network_secret = hkdf(salt, root, b"network\x00" + network)
        account_secret = hkdf(
            salt, network_secret, b"account\x00" + account.to_bytes(4, "big")
        )
        leaf = hkdf(
            salt, account_secret, b"purpose\x00" + purpose.to_bytes(2, "big")
        )
        leaves.add(leaf)
        lines.append(" ".join((
            root.hex(), network.hex(), str(account), str(purpose),
            network_secret.hex(), account_secret.hex(), leaf.hex(),
        )))
    if len(leaves) != len(cases):
        raise AssertionError("synthetic paths must have distinct leaves")
    return "\n".join(lines) + "\n", len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate fixed fixture")
    args = parser.parse_args()
    rfc_count = check_rfc5869()
    expected, count = fixture()
    path = Path(__file__).with_name("vectors.txt")
    if args.write:
        path.write_text(expected, encoding="ascii")
    if path.read_text(encoding="ascii") != expected:
        raise SystemExit("FAIL: vectors.txt differs from the independent reference")
    print(f"PASS: {rfc_count} RFC 5869 SHA-256 cases; {count} W03 vectors verified")


if __name__ == "__main__":
    main()
