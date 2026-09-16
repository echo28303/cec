#!/usr/bin/env python3
"""Independent Python document-05 encoding oracle; no native crypto verifier."""
import hashlib
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[1]


def h(tag, *fields):
    assert re.fullmatch(r"[A-Za-z0-9-]{1,64}", tag)
    encoded = tag.encode("ascii")
    return hashlib.sha256(b"CEC\0" + struct.pack("<H", len(encoded)) + encoded + struct.pack("<H", len(fields)) + b"".join(struct.pack("<Q", len(f)) + f for f in fields)).digest()


def cj(value):
    if value is None:
        return b"null"
    if isinstance(value, bool):
        return b"true" if value else b"false"
    if isinstance(value, int):
        if abs(value) > 2**53 - 1:
            raise ValueError("integer range")
        return str(value).encode("ascii")
    if isinstance(value, str):
        if not value.isascii():
            raise ValueError("non-ASCII")
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("ascii")
    if isinstance(value, list):
        return b"[" + b",".join(cj(x) for x in value) + b"]"
    if isinstance(value, dict):
        return b"{" + b",".join(cj(k) + b":" + cj(value[k]) for k in sorted(value)) + b"}"
    raise ValueError("unsupported type")


def statement(phase, network, config, profile, tx):
    return b"CEC-VOTE\0" + struct.pack("<HB", 0, phase) + network + config + profile + struct.pack("<Q", 0) + tx


def main():
    original = json.loads((ROOT / "fixtures/outer-wire-vectors.json").read_text())
    for v in original["hash_vectors"]:
        assert h(v["tag"], *(bytes.fromhex(x) for x in v["fields_hex"])).hex() == v["digest_hex"]
    assert cj(original["canonical_json"]["input"]).hex() == original["canonical_json"]["canonical_hex"]
    generated = json.loads((ROOT / "artifacts/signature-vectors.json").read_text())
    context = generated["context"]
    network, config, profile = [bytes.fromhex(context[x + "_hex"]) for x in ("network", "config", "profile")]
    tx = bytes.fromhex(generated["tx_id_hex"])
    assert (struct.pack("<H", 0) + network + config + profile + struct.pack("<QQB", 0, 7, 1)).hex() == generated["header_fee_7_hex"]
    for p in generated["phases"]:
        assert statement(p["phase"], network, config, profile, tx).hex() == p["statement_hex"]
        votes = [bytes.fromhex(v) for v in p["votes_hex"]]
        bitmap = sum(1 << struct.unpack("<I", v[33:37])[0] for v in votes)
        assert len(votes) == 3 and all(len(v) == 101 for v in votes)
        cert = bytes([p["phase"]]) + tx + struct.pack("<I", 1) + bytes([bitmap]) + struct.pack("<I", 3) + b"".join(v[37:] for v in votes)
        assert cert.hex() == p["certificate_hex"]
    native_dir = ROOT / "artifacts/native-vectors"
    if native_dir.is_dir():
        native = json.loads((native_dir / "roundtrip.json").read_text())
        payment = (native_dir / "payment.bin").read_bytes()
        network, config, profile = [bytes.fromhex(native[x]) for x in ("network_id", "config_hash", "profile_id")]
        expected_header = struct.pack("<H", 0) + network + config + profile + struct.pack("<QQB", 0, native["fee"], 1)
        assert payment[:115] == expected_header
        assert payment[115] == 3 and payment[156] == 2
        assert struct.unpack("<q", payment[116:124])[0] == native["fee"]
        assert struct.unpack("<I", payment[1797:1801])[0] == native["proof_bytes"]
        assert len(payment) == 115 + 1682 + 4 + native["proof_bytes"] + 192
        assert h("TX-ID", payment).hex() == native["payment_tx_id"]
        assert h("WALLET-AUTH", payment[:-192]).hex() == native["wallet_digest"]
        assert h("TX-ID", (native_dir / "respend.bin").read_bytes()).hex() == native["respend_tx_id"]
        print("PASS independent Python real native vector framing, fee, authorization digest and transaction IDs")
    print("PASS independent Python H/CJ/header/vote/certificate byte comparison; native payment verification is a separate gate")


if __name__ == "__main__":
    main()
