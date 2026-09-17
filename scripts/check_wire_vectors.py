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


def native_policy():
    """Use the frozen named native policies; this is not native verification."""
    art = ROOT / "artifacts"
    raw_profile = (art / "crypto-profile.json").read_bytes()
    profile = json.loads(raw_profile)
    lock = json.loads((art / "crypto-lock.json").read_bytes())
    facts = json.loads((art / "native-facts.json").read_bytes())
    assert cj(profile) == raw_profile
    assert profile["schema_version"] == facts["profile_schema_version"] == "cec-crypto-profile-v1"
    assert lock["schema_version"] == facts["lock_schema_version"] == "cec-crypto-lock-v1"
    assert lock["status"] == "VERIFIED_LOCAL" and facts["schema"] == "cec-native-profile-facts-v1"
    selectors = {
        "profile_name": "CEC-IRONWOOD-V3", "bundle_selector": "BundleVersion::ironwood_v3",
        "value_pool": "Ironwood", "protocol_version": "V3", "note_version": "V3",
        "circuit_version": "PostNu6_3", "proof_length_bytes": 7264,
    }
    for key, expected in selectors.items():
        assert all(type(value[key]) is type(expected) and value[key] == expected
                   for value in (profile, lock, facts))
    for key, expected in {"actions_per_payment": 2, "tree_depth": 32, "wire_revision": 0}.items():
        assert all(type(value[key]) is int and value[key] == expected for value in (profile, facts))
    # Locked upstream Ironwood bit layout: spend, output, cross-address. Values
    # come from the actual profile_facts calls to the named Flags constants.
    named = {"Flags::ENABLED": ("payment_flags", 0x01 | 0x02 | 0x04),
             "Flags::SPENDS_DISABLED": ("genesis_flags", 0x02 | 0x04)}
    policy = {}
    for name, (field, expected) in named.items():
        assert all(type(value[field]) is int and value[field] == expected
                   for value in (profile, lock, facts))
        policy[name] = facts[field]
    return policy, h("PROFILE", raw_profile)


def check_ledger_vectors(directory, policy, reference_profile):
    """Independent identity/history/state encoding; native root math is separate."""
    descriptor_raw = (directory / "network-descriptor.json").read_bytes()
    metadata_raw = (directory / "genesis-metadata.json").read_bytes()
    descriptor, metadata = map(json.loads, (descriptor_raw, metadata_raw))
    assert cj(descriptor) == descriptor_raw and cj(metadata) == metadata_raw
    boot = h("BOOT", descriptor_raw)
    assert boot.hex() == metadata["boot_id_hex"]
    network = h("NETWORK", bytes.fromhex(descriptor["network_nonce_hex"]))
    profile = reference_profile
    assert profile.hex() == descriptor["profile_id_hex"]
    bundles = (directory / "genesis-bundles.bin").read_bytes()
    count, = struct.unpack_from("<I", bundles)
    assert count == len(metadata["entries"])
    position, issued, identifiers = 4, 0, set()
    for index, entry in enumerate(metadata["entries"]):
        length, = struct.unpack_from("<I", bundles, position)
        position += 4
        bundle = bundles[position:position+length]
        position += length
        assert len(bundle) == length == 9142
        assert bundle[0] == policy["Flags::SPENDS_DISABLED"] and bundle[41] == 2
        assert entry["index"] == index
        assert h("GENESIS", boot, struct.pack("<I", index), bundle).hex() == entry["entry_id_hex"]
        balance, = struct.unpack_from("<q", bundle, 1)
        assert balance <= 0 and str(-balance) == entry["issued_atomic"]
        issued -= balance
        for action in range(2):
            nf = bundle[42 + action*820 + 32:42 + action*820 + 64]
            assert nf not in identifiers
            identifiers.add(nf)
    assert position == len(bundles) and str(issued) == metadata["issued_total_atomic"]
    genesis_hash = h("GENESIS", metadata_raw, bundles)
    config = h("CONFIG", boot, genesis_hash)
    state = json.loads((directory / "checkpoint-state.json").read_text())
    assert state["config_hash_hex"] == config.hex() and state["genesis_hash_hex"] == genesis_hash.hex()
    raw = (directory / "checkpoint-entry.bin").read_bytes()
    receipt_length, = struct.unpack_from("<I", raw)
    assert receipt_length == len(raw)-4
    receipt, position, fields = raw[4:], 0, []
    for _ in range(3):
        length, = struct.unpack_from("<I", receipt, position)
        position += 4
        fields.append(receipt[position:position+length])
        assert len(fields[-1]) == length
        position += length
    assert position == len(receipt)
    payment, rc, pc = fields
    assert len(payment) == 9257 and payment[115] == policy["Flags::ENABLED"] and payment[156] == 2
    fee = int(descriptor["fixed_fee_atomic"])
    assert payment[:115] == struct.pack("<H", 0)+network+config+profile+struct.pack("<QQB", 0, fee, 1)
    tx = h("TX-ID", payment)
    assert state["tx_ids"] == [tx.hex()]
    assert rc[:33] == bytes([1])+tx and pc[:33] == bytes([2])+tx
    for action in range(2):
        nf = payment[115+42+action*820+32:115+42+action*820+64]
        assert nf not in identifiers
        identifiers.add(nf)
    initial = state["genesis"]
    later = state["height_one"]
    assert initial["height"] == 0 and initial["tree_size"] == initial["spent_count"] == count*2
    assert later["height"] == 1 and later["tree_size"] == initial["tree_size"]+2
    assert later["spent_count"] == len(identifiers)
    history0 = h("HISTORY", genesis_hash)
    history1 = h("HISTORY", history0, struct.pack("<Q", 1), struct.pack("<I", 1)+tx)
    for item, history, burned in [(initial, history0, 0), (later, history1, fee)]:
        assert item["history_hex"] == history.hex()
        assert item["issued_atomic"] == str(issued) and item["burned_atomic"] == str(burned)
        digest = h("STATE", config, struct.pack("<Q", item["height"]), bytes.fromhex(item["root_hex"]),
                   struct.pack("<Q", item["tree_size"]), struct.pack("<Q", item["spent_count"]),
                   str(issued).encode(), str(burned).encode(), history)
        assert digest.hex() == item["state_hash_hex"]
    print("PASS independent Python canonical genesis, receipt, identity, history and state hashes; native roots verified separately")


def main():
    policy, reference_profile = native_policy()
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
        assert payment[115] == policy["Flags::ENABLED"] and payment[156] == 2
        assert struct.unpack("<q", payment[116:124])[0] == native["fee"]
        assert struct.unpack("<I", payment[1797:1801])[0] == native["proof_bytes"]
        assert len(payment) == 115 + 1682 + 4 + native["proof_bytes"] + 192
        assert h("TX-ID", payment).hex() == native["payment_tx_id"]
        assert h("WALLET-AUTH", payment[:-192]).hex() == native["wallet_digest"]
        assert h("TX-ID", (native_dir / "respend.bin").read_bytes()).hex() == native["respend_tx_id"]
        print("PASS independent Python real native vector framing, fee, authorization digest and transaction IDs")
    ledger_dir = ROOT / "artifacts/ledger-vectors"
    if ledger_dir.is_dir():
        check_ledger_vectors(ledger_dir, policy, reference_profile)
    print("PASS independent Python H/CJ/header/vote/certificate byte comparison; native payment verification is a separate gate")


if __name__ == "__main__":
    main()
